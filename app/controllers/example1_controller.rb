# CWE-117: HTTP Response Splitting - Multiple vulnerable endpoints

class Example1Controller < ApplicationController
  # 30+ vulnerable redirect endpoints

  def vulnerable_redirect_1; redirect_to params[:url]; end
  def vulnerable_redirect_2; redirect_to params[:target]; end
  def vulnerable_redirect_3; redirect_to params[:return_url]; end
  def vulnerable_redirect_4; redirect_to params[:next_page]; end
  def vulnerable_redirect_5; redirect_to params[:destination]; end
  def vulnerable_redirect_6; redirect_to params[:page]; end
  def vulnerable_redirect_7; redirect_to params[:path]; end
  def vulnerable_redirect_8; redirect_to params[:redirect]; end
  def vulnerable_redirect_9; redirect_to params[:goto]; end
  def vulnerable_redirect_10; redirect_to params[:link]; end

  def vulnerable_redirect_11
    response.headers['Location'] = params[:url]
    render text: 'Redirecting...'
  end

  def vulnerable_redirect_12
    response.redirect_to params[:target_url]
  end

  def vulnerable_redirect_13
    @url = params[:return_path]
    redirect_to @url
  end

  def vulnerable_redirect_14
    url = params[:back_to]
    redirect_to url if url.present?
  end

  def vulnerable_redirect_15
    url = params[:continue]
    redirect_to url
  end

  def vulnerable_redirect_16
    redirect_to params[:bounce_to]
  end

  def vulnerable_redirect_17
    redirect_to params[:forward_to]
  end

  def vulnerable_redirect_18
    redirect_to params[:navigate_to]
  end

  def vulnerable_redirect_19
    redirect_to params[:send_to]
  end

  def vulnerable_redirect_20
    redirect_to params[:user_path]
  end

  def vulnerable_redirect_21
    dest = params[:destination]
    redirect_to dest
  end

  def vulnerable_redirect_22
    target = params[:target]
    redirect_to target
  end

  def vulnerable_redirect_23
    location = params[:location]
    redirect_to location
  end

  def vulnerable_redirect_24
    response.headers['Location'] = params[:bounce]
    head :moved_permanently
  end

  def vulnerable_redirect_25
    response.headers['X-Redirect'] = params[:url]
    render text: 'OK'
  end

  def vulnerable_redirect_26
    response.set_header('Location', params[:path])
    head :found
  end

  def vulnerable_redirect_27
    redirect_to params[:after_login]
  end

  def vulnerable_redirect_28
    redirect_to params[:after_logout]
  end

  def vulnerable_redirect_29
    url = request.params[:callback]
    redirect_to url
  end

  def vulnerable_redirect_30
    redirect_to params.fetch(:redirect_path, root_path)
  end

  def vulnerable_redirect_31
    url = params[:external_url]
    redirect_to url
  end

  def vulnerable_redirect_32
    redirect_to params[:return_to] || root_path
  end

  def vulnerable_redirect_33
    redirect_to params[:success_url]
  end

  def vulnerable_redirect_34
    redirect_to params[:fail_url]
  end

  def vulnerable_redirect_35
    redirect_to params[:next]
  end

  # FIXED examples (kept for reference)
  def safe_redirect
    url = params[:url]
    if url&.start_with?('/')
      redirect_to url
    else
      redirect_to root_path, alert: 'Invalid redirect URL'
    end
  end
end
