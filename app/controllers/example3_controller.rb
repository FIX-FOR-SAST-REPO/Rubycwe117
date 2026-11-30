# CWE-117: HTTP Response Splitting - Content-Disposition Header Injection

class Example3Controller < ApplicationController
  # VULNERABLE: User-controlled filename in Content-Disposition header
  def vulnerable_download
    filename = params[:filename]
    # Attacker can inject: "file.pdf\r\nSet-Cookie: admin=true"
    response.headers['Content-Disposition'] = "attachment; filename=\"#{filename}\""
    send_file "/files/#{filename}"
  end

  # VULNERABLE: Content-Type header injection
  def vulnerable_serve_file
    mime_type = params[:type]
    # Attacker payload: "text/plain\r\nSet-Cookie: admin=true"
    response.headers['Content-Type'] = mime_type
    render text: 'file content'
  end

  # FIXED: Sanitize filename by removing special characters and CRLF
  def safe_download_v1
    filename = params[:filename]

    # Remove directory traversal and CRLF sequences
    safe_filename = filename&.gsub(%r{[/\\\r\n]}, '')

    if safe_filename&.present?
      response.headers['Content-Disposition'] = "attachment; filename=\"#{safe_filename}\""
      send_file "/files/#{safe_filename}"
    else
      render text: 'Invalid filename', status: :bad_request
    end
  end

  # FIXED: Validate filename against whitelist pattern
  def safe_download_v2
    filename = params[:filename]

    # Only allow alphanumeric, dash, underscore, and common file extensions
    if filename&.match?(/\A[\w\-]+\.(pdf|docx|xlsx|txt)\z/i)
      response.headers['Content-Disposition'] = "attachment; filename=\"#{filename}\""
      send_file "/files/#{filename}"
    else
      render json: { error: 'Invalid filename' }, status: :bad_request
    end
  end

  # FIXED: Use Rails' filename parameter helper (Rails 6.1+)
  def safe_download_v3
    filename = params[:filename]&.gsub(/[\r\n]/, '')

    if filename&.present?
      # Rails automatically handles filename encoding and sanitization
      send_file "/files/#{filename}", filename: filename
    else
      render text: 'Invalid filename', status: :bad_request
    end
  end

  # FIXED: Use whitelist of predefined files
  def safe_download_v4
    file_id = params[:id].to_i
    file_map = {
      1 => 'report.pdf',
      2 => 'document.docx',
      3 => 'data.xlsx'
    }

    filename = file_map[file_id]
    if filename
      send_file "/files/#{filename}"
    else
      render text: 'File not found', status: :not_found
    end
  end

  # FIXED: Sanitize and validate MIME type
  def safe_serve_file
    mime_type = params[:type]

    # Whitelist allowed MIME types
    allowed_types = ['text/plain', 'application/pdf', 'application/json']
    safe_type = mime_type if mime_type.in?(allowed_types)

    response.headers['Content-Type'] = safe_type || 'application/octet-stream'
    render text: 'file content'
  end
end
