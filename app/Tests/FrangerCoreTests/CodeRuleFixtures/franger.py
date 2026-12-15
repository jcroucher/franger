import os, subprocess, pickle, yaml, requests

def handler(request, cur, name):
    # ruleid: python-shell-true
    subprocess.run(f"tar xf {name}", shell=True)
    # ok: python-shell-true
    subprocess.run("make clean", shell=True)
    # ok: python-shell-true
    subprocess.run(["tar", "xf", name])
    # ruleid: python-os-system
    os.system("rm " + name)
    # ok: python-os-system
    os.system("clear")
    # ruleid: python-eval
    eval(request.args["q"])
    # ok: python-eval
    eval("1 + 1")
    # ruleid: python-unsafe-deserialization
    pickle.loads(request.data)
    # ruleid: python-unsafe-deserialization
    yaml.load(request.data)
    # ok: python-unsafe-deserialization
    yaml.load(request.data, Loader=yaml.SafeLoader)
    # ruleid: python-sql-formatting
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    # ruleid: python-sql-formatting
    cur.execute("SELECT * FROM users WHERE name = '%s'" % name)
    # ok: python-sql-formatting
    cur.execute("SELECT * FROM users WHERE name = %s", (name,))
    # ruleid: python-tls-verify-false
    requests.get("https://example.com", verify=False)
    # ok: python-tls-verify-false
    requests.get("https://example.com")
    # ruleid: weak-cipher-python
    AES.new(key, AES.MODE_ECB)
    # ok: weak-cipher-python
    AES.new(key, AES.MODE_GCM)

# ruleid: python-debug-on
app.run(host="0.0.0.0", debug=True)
# ok: python-debug-on
app.run(host="127.0.0.1")
