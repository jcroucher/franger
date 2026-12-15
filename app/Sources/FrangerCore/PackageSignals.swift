import Foundation

/// Offline warning signs about the packages in a lockfile, beyond OSV's known-bad lists (PLAN §5.7, A3):
///
/// - **Install scripts in new packages.** npm records `hasInstallScript` for every package in package-lock v2/v3,
///   and older pnpm lockfiles record `requiresBuild`. An install script runs on your Mac with your access the moment
///   the package installs, which is how most npm credential stealers start. A new dependency that runs one is worth a
///   look before the next install.
/// - **Lookalike names.** A direct dependency whose name is one typo away from a popular package (`expres`,
///   `crossenv`) and isn't itself a known package. Typosquats rely on a slip of the keyboard, or an AI assistant
///   inventing a plausible name.
///
/// Both are heuristics: they say "look at this", never "this is malware".
public enum PackageSignals {
    /// Names of packages whose lockfile entry says they run a script at install time. Nil when the lockfile format
    /// doesn't record it (Yarn, Bundler) or couldn't be read.
    public static func installScripts(lockfile path: String) -> Set<String>? {
        let name = (path as NSString).lastPathComponent
        guard ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml"].contains(name),
              let bytes = SSHRemediation.readNoFollow(path, limit: DependencyScan.maxLockfileBytes) else { return nil }
        if name == "pnpm-lock.yaml" { return pnpmBuilds(String(decoding: bytes, as: UTF8.self)) }
        return npmInstallScripts(bytes)
    }

    static func npmInstallScripts(_ bytes: [UInt8]) -> Set<String>? {
        guard let root = try? JSONSerialization.jsonObject(with: Data(bytes)) as? [String: Any],
              let packages = root["packages"] as? [String: Any] else { return nil } // v1 lockfiles don't record it
        var out: Set<String> = []
        for (key, value) in packages where !key.isEmpty {
            guard let v = value as? [String: Any], v["hasInstallScript"] as? Bool == true else { continue }
            out.insert(npmName(key, v))
        }
        return out
    }

    /// pnpm v6–v8 write `requiresBuild: true` under a package's key; v9 dropped it, which reads as "not recorded".
    static func pnpmBuilds(_ text: String) -> Set<String>? {
        var out: Set<String> = []
        var current = ""
        var recorded = false
        for line in text.split(separator: "\n") {
            let indent = line.prefix { $0 == " " }.count
            let t = line.trimmingCharacters(in: .whitespaces)
            if indent == 2, t.hasSuffix(":") {
                current = LockfileSources.packageName(fromSpec: t.dropLast().trimmingCharacters(in: CharacterSet(charactersIn: "'\"/")))
            } else if t == "requiresBuild: true", !current.isEmpty {
                out.insert(current)
                recorded = true
            } else if t.hasPrefix("lockfileVersion:") {
                let v = t.dropFirst("lockfileVersion:".count).trimmingCharacters(in: CharacterSet(charactersIn: " '\""))
                recorded = recorded || (Double(v) ?? 9) < 9
            }
        }
        return recorded ? out : nil
    }

    // MARK: - Direct dependencies

    /// The packages the project asks for by name (package.json next to an npm lockfile, the DEPENDENCIES section of
    /// a Gemfile.lock). Typosquats arrive as direct dependencies: someone typed or pasted the wrong name.
    public static func directDependencies(lockfile path: String) -> Set<String> {
        let dir = (path as NSString).deletingLastPathComponent
        switch (path as NSString).lastPathComponent {
        case "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock":
            guard let bytes = SSHRemediation.readNoFollow(dir + "/package.json", limit: 4 << 20),
                  let root = try? JSONSerialization.jsonObject(with: Data(bytes)) as? [String: Any] else { return [] }
            var out: Set<String> = []
            for key in ["dependencies", "devDependencies", "optionalDependencies"] {
                for (name, spec) in root[key] as? [String: Any] ?? [:] {
                    // "alias": "npm:real-package@^1" installs real-package under another name.
                    if let s = spec as? String, s.hasPrefix("npm:") { out.insert(LockfileSources.packageName(fromSpec: String(s.dropFirst(4)))) }
                    else { out.insert(name) }
                }
            }
            return out
        case "Gemfile.lock", "gems.locked":
            guard let bytes = SSHRemediation.readNoFollow(path, limit: DependencyScan.maxLockfileBytes) else { return [] }
            var out: Set<String> = [], inSection = false
            for line in String(decoding: bytes, as: UTF8.self).split(separator: "\n") {
                if !line.hasPrefix(" ") { inSection = line == "DEPENDENCIES"; continue }
                if inSection, line.hasPrefix("  "), !line.hasPrefix("   "), let name = line.split(separator: " ").first {
                    out.insert(String(name).trimmingCharacters(in: CharacterSet(charactersIn: "!")))
                }
            }
            return out
        default:
            return []
        }
    }

    /// Locked versions read straight from package-lock v2/v3 or Gemfile.lock, for when OSV-Scanner didn't list the
    /// lockfile's packages (no vulnerability data yet). Nil for other formats.
    public static func lockedPackages(lockfile path: String) -> [DependencyScan.Package]? {
        let name = (path as NSString).lastPathComponent
        guard let bytes = SSHRemediation.readNoFollow(path, limit: DependencyScan.maxLockfileBytes) else { return nil }
        switch name {
        case "package-lock.json", "npm-shrinkwrap.json":
            guard let root = try? JSONSerialization.jsonObject(with: Data(bytes)) as? [String: Any],
                  let packages = root["packages"] as? [String: Any] else { return nil }
            var out: Set<DependencyScan.Package> = []
            for (key, value) in packages where key.contains("node_modules/") {
                guard let v = value as? [String: Any], !(v["link"] as? Bool ?? false), let version = v["version"] as? String else { continue }
                out.insert(.init(name: npmName(key, v), version: version))
            }
            return out.sorted()
        case "Gemfile.lock", "gems.locked":
            var out: Set<DependencyScan.Package> = [], inSpecs = false
            for line in String(decoding: bytes, as: UTF8.self).split(separator: "\n") {
                if !line.hasPrefix(" ") { inSpecs = false; continue }
                if line.trimmingCharacters(in: .whitespaces) == "specs:" { inSpecs = true; continue }
                // "    rack (3.0.0)" is a spec; deeper lines are its own dependencies.
                guard inSpecs, line.hasPrefix("    "), !line.hasPrefix("     "),
                      let open = line.firstIndex(of: "("), line.hasSuffix(")") else { continue }
                let n = line[..<open].trimmingCharacters(in: .whitespaces)
                let v = line[line.index(after: open)..<line.index(before: line.endIndex)]
                if !n.isEmpty { out.insert(.init(name: n, version: String(v))) }
            }
            return out.sorted()
        default:
            return nil
        }
    }

    /// A package-lock entry's real package name: its `name` field (set for aliases, `"x": "npm:real@1"`, which install
    /// under node_modules/x), else the folder it installs into.
    static func npmName(_ key: String, _ v: [String: Any]) -> String {
        if let n = v["name"] as? String, !n.isEmpty { return n }
        return key.components(separatedBy: "node_modules/").last ?? key
    }

    /// Names the lockfile itself shows downloading from a public default registry over HTTPS, read from each
    /// package's download URL (so aliases give the real name). Nil when the format doesn't record where packages
    /// come from (Yarn Berry, pnpm v9, bun, package-lock v1): then nothing is looked up, because a private package's
    /// name must never be sent to the public registry.
    public static func publicRegistryNames(lockfile path: String) -> Set<String>? {
        registrySources(lockfile: path)?.names
    }

    /// The package a default-registry tarball URL downloads ("/name/-/name-1.0.0.tgz", "/@scope%2fname/-/…"), or nil.
    static func registryTarballName(_ raw: String) -> String? {
        guard let u = URL(string: raw.trimmingCharacters(in: CharacterSet(charactersIn: "\"' "))), u.scheme == "https",
              let h = u.host?.lowercased(), LockfileSources.defaultRegistries.contains(h), u.user == nil, u.port == nil || u.port == 443
        else { return nil }
        let path = u.path
        guard let r = path.range(of: "/-/") else { return nil }
        let name = String(path[..<r.lowerBound].dropFirst()).replacingOccurrences(of: "%2f", with: "/", options: .caseInsensitive)
        return name.isEmpty ? nil : name
    }

    /// Public registry names, plus package-lock entries whose registry download is a different package from the
    /// entry itself (aliases are already resolved, so a mismatch means the lockfile was edited to swap the code).
    static func registrySources(lockfile path: String) -> (names: Set<String>, mismatched: [String])? {
        let file = (path as NSString).lastPathComponent
        guard let bytes = SSHRemediation.readNoFollow(path, limit: DependencyScan.maxLockfileBytes) else { return nil }
        func fromURL(_ raw: String) -> String? { registryTarballName(raw) }
        switch file {
        case "package-lock.json", "npm-shrinkwrap.json":
            guard let root = try? JSONSerialization.jsonObject(with: Data(bytes)) as? [String: Any],
                  let packages = root["packages"] as? [String: Any] else { return nil }
            var out: Set<String> = [], mismatched: Set<String> = []
            for (key, value) in packages where key.contains("node_modules/") {
                guard let v = value as? [String: Any], let resolved = v["resolved"] as? String, let n = fromURL(resolved) else { continue }
                let entry = npmName(key, v)
                if n == entry { out.insert(n) } else { mismatched.insert(entry + " → " + n) }
            }
            return (out, mismatched.sorted())
        case "yarn.lock":
            let text = String(decoding: bytes, as: UTF8.self)
            guard !text.contains("__metadata:") else { return nil } // Berry doesn't record the registry
            var out: Set<String> = []
            for line in text.split(separator: "\n") {
                let t = line.trimmingCharacters(in: .whitespaces)
                if t.hasPrefix("resolved "), let n = fromURL(String(t.dropFirst("resolved ".count))) { out.insert(n) }
            }
            return (out, [])
        case "Gemfile.lock", "gems.locked":
            var out: Set<String> = [], section = "", publicRemote = false, inSpecs = false
            for line in String(decoding: bytes, as: UTF8.self).split(separator: "\n") {
                if !line.hasPrefix(" ") { section = String(line); publicRemote = false; inSpecs = false; continue }
                let t = line.trimmingCharacters(in: .whitespaces)
                if t.hasPrefix("remote: ") {
                    let u = URL(string: String(t.dropFirst("remote: ".count)))
                    publicRemote = section == "GEM" && u?.scheme == "https" && u?.user == nil && (u?.port == nil || u?.port == 443)
                        && LockfileSources.defaultRegistries.contains(u?.host?.lowercased() ?? "")
                } else if t == "specs:" { inSpecs = true }
                else if inSpecs, publicRemote, line.hasPrefix("    "), !line.hasPrefix("     "), let n = t.split(separator: " ").first {
                    out.insert(String(n))
                }
            }
            return (out, [])
        default:
            return nil
        }
    }

    // MARK: - Lookalike names

    /// The popular package `name` imitates, or nil. `name` must not itself be a known package; it matches when it
    /// equals a popular name once "-", "_" and "." are ignored (`crossenv`), or is one edit (a missing, extra,
    /// changed or swapped character) from a popular name of five or more characters (`expres`, `loadsh`).
    public static func lookalike(_ name: String, ecosystem: String) -> String? {
        let known: Set<String>
        switch ecosystem {
        case "npm": known = popularNPM
        case "RubyGems": known = popularGems
        default: return nil
        }
        let n = name.lowercased()
        guard !n.hasPrefix("@"), !known.contains(n), n.count >= 3, n.count <= 64 else { return nil }
        func squash(_ s: String) -> String { String(s.filter { $0 != "-" && $0 != "_" && $0 != "." }) }
        let sq = squash(n)
        var best: String?
        for p in known.sorted() {
            if squash(p) == sq { return p }
            if best == nil, p.count >= 5, abs(p.count - n.count) <= 1, editDistanceIsOne(Array(n), Array(p)) { best = p }
        }
        return best
    }

    /// Damerau–Levenshtein distance exactly 1 (one insertion, deletion, substitution or adjacent swap).
    static func editDistanceIsOne(_ a: [Character], _ b: [Character]) -> Bool {
        if a == b { return false }
        if a.count == b.count {
            let diffs = a.indices.filter { a[$0] != b[$0] }
            if diffs.count == 1 { return true }
            return diffs.count == 2 && diffs[1] == diffs[0] + 1 && a[diffs[0]] == b[diffs[1]] && a[diffs[1]] == b[diffs[0]]
        }
        let (short, long) = a.count < b.count ? (a, b) : (b, a)
        guard long.count == short.count + 1 else { return false }
        var i = 0
        while i < short.count, short[i] == long[i] { i += 1 }
        return Array(short[i...]) == Array(long[(i + 1)...])
    }

    // Well-known packages. Being on the list exempts a name (so `preact` isn't a lookalike of `react`); each entry is
    // also a name worth imitating. Unscoped names only.
    static let popularNPM: Set<String> = [
        "react", "react-dom", "preact", "vue", "svelte", "angular", "next", "nuxt", "gatsby", "remix", "astro", "solid-js",
        "express", "koa", "fastify", "hapi", "restify", "connect", "body-parser", "cookie-parser", "cors", "helmet", "morgan",
        "multer", "compression", "serve-static", "express-session", "passport", "jsonwebtoken", "bcrypt", "bcryptjs",
        "lodash", "lodash-es", "underscore", "ramda", "immer", "immutable", "rxjs", "async", "bluebird", "q",
        "axios", "node-fetch", "cross-fetch", "got", "request", "superagent", "ky", "undici", "ws", "socket.io",
        "socket.io-client", "graphql", "apollo-server", "typescript", "ts-node", "tslib", "tsx", "esbuild", "webpack",
        "webpack-cli", "rollup", "vite", "parcel", "babel-core", "browserify", "gulp", "grunt", "eslint", "prettier",
        "jest", "mocha", "chai", "sinon", "jasmine", "karma", "vitest", "cypress", "playwright", "puppeteer", "supertest",
        "nodemon", "pm2", "forever", "concurrently", "cross-env", "dotenv", "dotenv-expand", "rimraf", "mkdirp", "glob",
        "minimatch", "chokidar", "fs-extra", "graceful-fs", "del", "execa", "shelljs", "cross-spawn", "which", "semver",
        "yargs", "commander", "minimist", "inquirer", "chalk", "colors", "color", "kleur", "picocolors", "ora", "debug",
        "winston", "pino", "bunyan", "log4js", "moment", "dayjs", "date-fns", "luxon", "uuid", "nanoid", "shortid",
        "crypto-js", "bignumber.js", "decimal.js", "validator", "joi", "yup", "zod", "ajv", "classnames", "clsx",
        "styled-components", "emotion", "tailwindcss", "postcss", "autoprefixer", "sass", "less", "stylus", "bootstrap",
        "jquery", "d3", "chart.js", "three", "redux", "react-redux", "mobx", "zustand", "recoil", "jotai", "formik",
        "react-router", "react-router-dom", "react-query", "swr", "mongoose", "mongodb", "mysql", "mysql2", "pg",
        "sequelize", "typeorm", "prisma", "knex", "redis", "ioredis", "sqlite3", "better-sqlite3", "electron",
        "electron-builder", "aws-sdk", "firebase", "firebase-admin", "stripe", "twilio", "nodemailer", "sharp", "jimp",
        "canvas", "cheerio", "jsdom", "marked", "markdown-it", "highlight.js", "handlebars", "ejs", "pug", "mustache",
        "nunjucks", "yaml", "js-yaml", "xml2js", "fast-xml-parser", "csv-parse", "papaparse", "qs", "query-string",
        "form-data", "busboy", "mime", "mime-types", "path-to-regexp", "http-proxy", "http-proxy-middleware", "ethers",
        "web3", "bn.js", "tweetnacl", "node-forge", "jose", "openai", "langchain", "core-js", "regenerator-runtime",
        "object-assign", "inherits", "safe-buffer", "string-width", "strip-ansi", "ansi-regex", "ansi-styles",
        "supports-color", "has-flag", "escape-string-regexp", "readable-stream", "buffer", "events", "process", "util",
        "path", "url", "punycode", "iconv-lite", "once", "wrappy", "isarray", "kind-of", "is-number", "fill-range",
        "braces", "micromatch", "picomatch", "event-stream", "flatmap-stream", "left-pad", "ua-parser-js", "coa", "rc",
        "eslint-scope", "node-ipc", "faker", "nx", "turbo", "lerna", "husky", "lint-staged", "serve", "http-server",
        "body", "raw-body", "cookie", "statuses", "depd", "send", "finalhandler", "accepts", "negotiator", "vary",
    ]

    static let popularGems: Set<String> = [
        "rails", "railties", "activesupport", "activerecord", "actionpack", "actionview", "activemodel", "actionmailer",
        "activejob", "actioncable", "activestorage", "rack", "rack-test", "rack-cors", "sinatra", "puma", "unicorn",
        "thin", "passenger", "rake", "bundler", "thor", "nokogiri", "json", "oj", "multi_json", "httparty", "faraday",
        "rest-client", "excon", "typhoeus", "net-http", "devise", "omniauth", "warden", "pundit", "cancancan", "bcrypt",
        "jwt", "doorkeeper", "rspec", "rspec-rails", "rspec-core", "minitest", "capybara", "selenium-webdriver",
        "factory_bot", "factory_bot_rails", "faker", "webmock", "vcr", "simplecov", "rubocop", "rubocop-rails",
        "standard", "brakeman", "bundler-audit", "pry", "pry-rails", "byebug", "debug", "irb", "sidekiq", "resque",
        "delayed_job", "good_job", "solid_queue", "redis", "hiredis", "pg", "mysql2", "sqlite3", "mongoid", "sequel",
        "kaminari", "will_paginate", "pagy", "ransack", "friendly_id", "paperclip", "carrierwave", "shrine",
        "image_processing", "mini_magick", "aws-sdk", "aws-sdk-s3", "aws-sdk-core", "fog", "stripe", "twilio-ruby",
        "sendgrid-ruby", "mail", "premailer", "sass", "sassc", "sass-rails", "sprockets", "sprockets-rails", "webpacker",
        "jsbundling-rails", "cssbundling-rails", "importmap-rails", "turbo-rails", "stimulus-rails", "tailwindcss-rails",
        "propshaft", "haml", "slim", "erubi", "jbuilder", "active_model_serializers", "dotenv", "dotenv-rails", "figaro",
        "bootsnap", "listen", "spring", "rubyzip", "mime-types", "addressable", "public_suffix", "concurrent-ruby",
        "i18n", "tzinfo", "zeitwerk", "activeadmin", "rails_admin", "sorbet", "graphql", "grape", "rouge", "kramdown",
        "redcarpet", "commonmarker", "chronic", "whenever", "clockwork", "rufus-scheduler", "bootstrap", "jquery-rails",
        "colorize", "rainbow", "tty-prompt", "highline", "ffi", "rexml", "strong_migrations", "lograge",
        "sentry-ruby", "sentry-rails", "honeybadger", "newrelic_rpm", "skylight", "rack-attack", "rack-mini-profiler",
        "bullet", "annotate", "letter_opener", "foreman", "capistrano", "kamal", "mina", "net-ssh", "net-scp", "ed25519",
        "bcrypt_pbkdf", "openssl", "digest", "rbnacl", "money", "money-rails", "geocoder", "countries", "phonelib",
    ]
}
