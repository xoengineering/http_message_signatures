require 'rack'

module HTTPMessageSignatures
  # Rack middleware that verifies HTTP message signatures on incoming requests.
  #
  # Supports both draft-cavage and RFC 9421 signatures. Detects which format
  # is present based on the headers: RFC 9421 uses Signature-Input, while
  # draft-cavage uses the Signature header alone.
  #
  # @example Basic usage in config.ru
  #   use HTTPMessageSignatures::RackMiddleware do |key_id|
  #     fetch_public_key(key_id)
  #   end
  #
  # @example With options
  #   use HTTPMessageSignatures::RackMiddleware,
  #     paths:      ['/inbox'],
  #     clock_skew: 300,
  #     on_failure: ->(env, error) { [403, {}, ['Forbidden']] }
  #   do |key_id|
  #     fetch_public_key(key_id)
  #   end
  class RackMiddleware
    DEFAULT_FAILURE_RESPONSE = [401, { 'content-type' => 'text/plain' }, ['Unauthorized']].freeze

    # @param app [#call] The next Rack app
    # @param clock_skew [Integer, nil] Clock skew for Cavage Date validation (default: 12h)
    # @param on_failure [Proc, nil] Custom failure handler, receives (env, error) and returns Rack response
    # @param paths [Array<String>, nil] Only verify requests matching these path prefixes (nil = all)
    # @yield [key_id] Block to resolve a key_id to an OpenSSL public key
    def initialize app, clock_skew: Cavage::Verifier::DEFAULT_CLOCK_SKEW, on_failure: nil, paths: nil, &key_resolver
      @app          = app
      @paths        = paths
      @key_resolver = key_resolver
      @on_failure   = on_failure
      @cavage       = Cavage::Verifier.new clock_skew: clock_skew
      @rfc9421      = RFC9421::Verifier.new
    end

    def call env
      return @app.call(env) unless verify_path?(env)

      headers = extract_headers env
      return @app.call(env) unless signed_request?(headers)

      body = read_body env
      verify_request env, headers, body
    rescue ParseError, VerificationError, KeyError => e
      failure_response env, e
    end

    private

    def verify_path? env
      return true unless @paths

      path = env['PATH_INFO']
      @paths.any? { |prefix| path.start_with? prefix }
    end

    def signed_request? headers
      headers.key?('Signature') || headers.key?('Signature-Input')
    end

    def extract_headers env
      headers = {}
      env.each do |key, value|
        next unless key.start_with? 'HTTP_'

        header_name = key[5..].tr('_', '-').split('-').map(&:capitalize).join('-')
        headers[header_name] = value
      end
      headers['Host'] = env['HTTP_HOST'] || env['SERVER_NAME']
      headers
    end

    def read_body env
      input = env['rack.input']
      return nil unless input

      body = input.read
      input.rewind
      body
    end

    def verify_request env, headers, body
      if headers.key? 'Signature-Input'
        verify_rfc9421 env, headers
      else
        verify_cavage env, headers, body
      end
    end

    def verify_cavage env, headers, body
      method = env['REQUEST_METHOD']
      path   = build_path env

      verified = @cavage.verify(headers: headers, method: method, path: path, body: body, &@key_resolver)

      return failure_response(env, VerificationError.new('Invalid signature')) unless verified

      env['http_signature.verified'] = true
      @app.call env
    end

    def verify_rfc9421 env, headers
      method = env['REQUEST_METHOD']
      url    = build_url env

      result = @rfc9421.verify(headers: headers, method: method, url: url) do |key_id, _alg|
        @key_resolver.call key_id
      end

      return failure_response(env, VerificationError.new('Invalid signature')) unless result.verified

      env['http_signature.verified'] = true
      env['http_signature.key_id']   = result.key_id
      env['http_signature.algorithm'] = result.algorithm
      @app.call env
    end

    def build_path env
      path = env['PATH_INFO']
      query = env['QUERY_STRING']
      query && !query.empty? ? "#{path}?#{query}" : path
    end

    def build_url env
      scheme = env['rack.url_scheme'] || 'https'
      host   = env['HTTP_HOST'] || env['SERVER_NAME']
      path   = build_path env
      "#{scheme}://#{host}#{path}"
    end

    def failure_response env, error
      return @on_failure.call(env, error) if @on_failure

      DEFAULT_FAILURE_RESPONSE
    end
  end
end
