# CWE-117: HTTP Response Splitting - Session Token Header Injection

class Example2Controller < ApplicationController
  # VULNERABLE: Directly use user input in HTTP header
  def vulnerable_set_header
    token = params[:token]
    # Attacker can inject: "value\r\nSet-Cookie: admin=true"
    response.headers['X-Session-Token'] = token
    render json: { status: 'ok' }
  end

  # VULNERABLE: Set-Cookie with user input
  def vulnerable_set_cookie
    session_id = params[:session_id]
    response.set_cookie('session', value: session_id)  # Still vulnerable to CRLF
    render json: { logged_in: true }
  end

  # FIXED: Sanitize header value by removing CRLF sequences
  def safe_set_header
    token = params[:token]
    # Remove carriage return and newline characters
    safe_token = token&.gsub(/[\r\n]/, '')
    response.headers['X-Session-Token'] = safe_token
    render json: { status: 'ok' }
  end

  # FIXED: Validate and sanitize token format
  def safe_set_header_v2
    token = params[:token]

    # Validate token format (alphanumeric only)
    if token&.match?(/\A[a-zA-Z0-9\-_]{20,}\z/)
      response.headers['X-Session-Token'] = token
      render json: { status: 'ok' }
    else
      render json: { error: 'Invalid token format' }, status: :bad_request
    end
  end

  # FIXED: Use Rails' built-in cookie handling (automatically sanitizes)
  def safe_set_cookie
    session_id = params[:session_id]&.gsub(/[\r\n]/, '')

    if session_id&.present?
      cookies[:session] = {
        value: session_id,
        httponly: true,
        secure: true,
        same_site: :strict
      }
      render json: { logged_in: true }
    else
      render json: { error: 'Invalid session' }, status: :bad_request
    end
  end
end
