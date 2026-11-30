# CWE-117: HTTP Response Splitting - Redirect Parameter Injection

class Example1Controller < ApplicationController
  # VULNERABLE: User input directly used in redirect header
  def vulnerable_redirect
    url = params[:url]
    redirect_to url  # Attacker can inject: "\r\nSet-Cookie: admin=true"
  end

  # FIXED: Validate URL before redirect
  def safe_redirect
    url = params[:url]

    # Option 1: Whitelist local paths
    if url&.start_with?('/')
      redirect_to url
    else
      redirect_to root_path, alert: 'Invalid redirect URL'
    end
  end

  # FIXED: Use verified_request_origin_header
  def safe_redirect_v2
    url = params[:url]

    # Option 2: Validate against whitelist of allowed hosts
    allowed_hosts = ['example.com', 'trusted-site.com']
    if url&.include?('://') && URI.parse(url).host.in?(allowed_hosts)
      redirect_to url
    elsif url&.start_with?('/')
      redirect_to url
    else
      redirect_to root_path
    end
  rescue URI::InvalidURIError
    redirect_to root_path
  end
end
