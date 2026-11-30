Rails.application.routes.draw do
  # Example 1: Redirect injection
  get 'example1/vulnerable_redirect', to: 'example1#vulnerable_redirect'
  get 'example1/safe_redirect', to: 'example1#safe_redirect'
  get 'example1/safe_redirect_v2', to: 'example1#safe_redirect_v2'

  # Example 2: Header injection
  get 'example2/vulnerable_set_header', to: 'example2#vulnerable_set_header'
  get 'example2/vulnerable_set_cookie', to: 'example2#vulnerable_set_cookie'
  get 'example2/safe_set_header', to: 'example2#safe_set_header'
  get 'example2/safe_set_header_v2', to: 'example2#safe_set_header_v2'
  get 'example2/safe_set_cookie', to: 'example2#safe_set_cookie'

  # Example 3: Content-Disposition injection
  get 'example3/vulnerable_download', to: 'example3#vulnerable_download'
  get 'example3/vulnerable_serve_file', to: 'example3#vulnerable_serve_file'
  get 'example3/safe_download_v1', to: 'example3#safe_download_v1'
  get 'example3/safe_download_v2', to: 'example3#safe_download_v2'
  get 'example3/safe_download_v3', to: 'example3#safe_download_v3'
  get 'example3/safe_download_v4', to: 'example3#safe_download_v4'
  get 'example3/safe_serve_file', to: 'example3#safe_serve_file'

  root 'pages#index'
end
