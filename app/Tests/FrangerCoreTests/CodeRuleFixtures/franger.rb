class UsersController < ApplicationController
  # ruleid: rails-csrf-disabled
  skip_before_action :verify_authenticity_token

  def index
    # ruleid: ruby-command-injection
    system("convert #{params[:file]} out.png")
    # ok: ruby-command-injection
    system("convert", params[:file], "out.png")
    # ruleid: ruby-command-injection
    out = `ls #{dir}`
    # ruleid: ruby-kernel-open-params
    open(params[:url])
    # ruleid: ruby-dynamic-dispatch-params
    @user.send(params[:action_name])
    # ruleid: ruby-dynamic-dispatch-params
    klass = params[:type].constantize
    # ruleid: ruby-eval
    eval(code)
    # ruleid: ruby-unsafe-deserialization
    Marshal.load(cookies[:state])
    # ok: ruby-unsafe-deserialization
    YAML.safe_load(text)
    # ruleid: rails-sql-interpolation
    User.where("name = '#{params[:name]}'")
    # ok: rails-sql-interpolation
    User.where("name = ?", params[:name])
    # ruleid: rails-sql-interpolation
    User.order(params[:sort])
    # ruleid: rails-sql-interpolation
    ActiveRecord::Base.connection.execute("DELETE FROM t WHERE id = #{id}")
    # ruleid: rails-xss
    @bio = params[:bio].html_safe
    # ruleid: rails-render-params
    render params[:template]
    # ruleid: rails-render-params
    render inline: template_text
    # ok: rails-render-params
    render :index
    # ruleid: rails-open-redirect
    redirect_to params[:return_to]
    # ok: rails-open-redirect
    redirect_to root_path
    # ruleid: rails-permit-all
    User.create(params.permit!)
    # ruleid: ruby-tls-verify-none
    http.verify_mode = OpenSSL::SSL::VERIFY_NONE
    # ruleid: weak-cipher-ruby
    c = OpenSSL::Cipher.new("des-ede3-cbc")
    # ok: weak-cipher-ruby
    c = OpenSSL::Cipher.new("aes-256-gcm")
  end
end
