# Ruby CWE-117 Consolidated Test Cases

This repository contains multiple examples of **CWE-117: Improper Neutralization of CRLF Sequences in HTTP Headers** vulnerabilities in Ruby applications.

## CWE Description

CWE-117 occurs when user-controlled input is used in HTTP response headers without proper sanitization, allowing attackers to inject CRLF (Carriage Return/Line Feed) sequences to:
- Inject arbitrary headers
- Perform HTTP response splitting attacks
- Cache poisoning
- Cross-site scripting (XSS)

## Vulnerable Examples

### Example 1: Redirect Parameter Injection (VULNERABLE)
**File:** `app/controllers/example1_controller.rb`

```ruby
# VULNERABLE: User input directly used in redirect header
def redirect_user
  redirect_to params[:url]  # Attacker can inject CRLF: "\r\nSet-Cookie: admin=true"
end
```

### Example 2: Session Token in Header (VULNERABLE)
**File:** `app/controllers/example2_controller.rb`

```ruby
# VULNERABLE: User-controlled token in Set-Cookie
def login
  response.headers['Set-Cookie'] = "session=#{params[:token]}"  # Can inject CRLF
end
```

### Example 3: Content-Disposition Header (VULNERABLE)
**File:** `app/controllers/example3_controller.rb`

```ruby
# VULNERABLE: Filename from user input
def download_file
  response.headers['Content-Disposition'] = "attachment; filename=#{params[:filename]}"
end
```

## Fixed Examples

### Example 1 Fixed: Redirect Validation
```ruby
# FIXED: Validate URL before redirect
def redirect_user
  url = params[:url]
  if url&.start_with?('/')
    redirect_to url
  else
    redirect_to root_path
  end
end
```

### Example 2 Fixed: Header Sanitization
```ruby
# FIXED: Sanitize token to remove CRLF characters
def login
  token = params[:token]&.gsub(/[\r\n]/, '')
  response.headers['Set-Cookie'] = "session=#{token}"
end
```

### Example 3 Fixed: Filename Validation
```ruby
# FIXED: Validate and sanitize filename
def download_file
  filename = params[:filename]
  if filename&.match?(/\A[\w\s\-\.]+\z/)
    response.headers['Content-Disposition'] = "attachment; filename=#{filename}"
  end
end
```

## Running Tests

```bash
bundle install
bundle exec rspec
```

## Remediation Strategies

1. **Input Validation**: Validate URLs against a whitelist
2. **Header Sanitization**: Remove CRLF characters from user input
3. **URL Encoding**: Properly encode header values
4. **Framework Protection**: Use framework helpers that escape headers

## References

- [CWE-117 on MITRE](https://cwe.mitre.org/data/definitions/117.html)
- [OWASP HTTP Response Splitting](https://owasp.org/www-community/attacks/HTTP_Response_Splitting)
