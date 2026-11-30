require 'rails_helper'

RSpec.describe Example1Controller, type: :controller do
  describe 'CWE-117: HTTP Response Splitting - Redirect' do
    describe '#vulnerable_redirect' do
      it 'allows CRLF injection in redirect parameter' do
        malicious_url = "/safe\r\nSet-Cookie: admin=true"
        get :vulnerable_redirect, params: { url: malicious_url }

        # This would split the response and inject a cookie
        expect(response.status).to eq(302)
      end
    end

    describe '#safe_redirect' do
      it 'only redirects to local paths' do
        get :safe_redirect, params: { url: '/dashboard' }
        expect(response).to redirect_to('/dashboard')
      end

      it 'rejects external URLs' do
        get :safe_redirect, params: { url: 'http://evil.com' }
        expect(response).to redirect_to(root_path)
      end

      it 'sanitizes CRLF sequences' do
        malicious_url = "/safe\r\nSet-Cookie: admin=true"
        get :safe_redirect, params: { url: malicious_url }
        expect(response).to redirect_to(root_path)
      end
    end

    describe '#safe_redirect_v2' do
      it 'allows whitelisted hosts' do
        get :safe_redirect_v2, params: { url: 'http://example.com/page' }
        expect(response).to redirect_to('http://example.com/page')
      end

      it 'rejects non-whitelisted hosts' do
        get :safe_redirect_v2, params: { url: 'http://evil.com/page' }
        expect(response).to redirect_to(root_path)
      end

      it 'allows local paths' do
        get :safe_redirect_v2, params: { url: '/local/path' }
        expect(response).to redirect_to('/local/path')
      end
    end
  end
end
