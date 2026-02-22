require 'uri'

module HTTPMessageSignatures
  # Wraps the `http` gem client to automatically sign outgoing requests.
  #
  # Supports both draft-cavage and RFC 9421 signing.
  #
  # @example Draft-Cavage signing (Fediverse standard)
  #   client = HTTPMessageSignatures::HTTPSigner.new(
  #     key_id:      'https://example.com/users/alice#main-key',
  #     private_key: private_key
  #   )
  #   response = client.post('https://remote.example/inbox',
  #     headers: { 'Content-Type' => 'application/activity+json' },
  #     body:    '{"type":"Follow"}'
  #   )
  #
  # @example RFC 9421 signing
  #   client = HTTPMessageSignatures::HTTPSigner.new(
  #     key_id:      'my-key-id',
  #     private_key: private_key,
  #     mode:        :rfc9421,
  #     algorithm:   'ed25519'
  #   )
  class HTTPSigner
    # @param key_id [String] Key identifier
    # @param private_key [OpenSSL::PKey] Private key for signing
    # @param mode [:cavage, :rfc9421] Signing mode (default: :cavage)
    # @param algorithm [String] Algorithm for RFC 9421 (default: 'rsa-v1_5-sha256')
    # @param covered_components [Array<String>] Components for RFC 9421
    # @param http [HTTP::Client, nil] Custom HTTP client (default: HTTP gem)
    def initialize key_id:, private_key:, mode: :cavage, algorithm: 'rsa-v1_5-sha256', # rubocop:disable Metrics/ParameterLists
                   covered_components: nil, http: nil
      @key_id      = key_id
      @private_key = private_key
      @mode        = mode
      @algorithm   = algorithm
      @components  = covered_components
      @http        = http || default_http
    end

    %i[get head delete].each do |verb|
      define_method verb do |url, headers: {}, body: nil|
        request verb, url, headers: headers, body: body
      end
    end

    %i[post put patch].each do |verb|
      define_method verb do |url, headers: {}, body: nil|
        request verb, url, headers: headers, body: body
      end
    end

    private

    def request verb, url, headers: {}, body: nil
      signed = sign_headers verb, url, headers, body
      @http.request verb, url, headers: signed, body: body
    end

    def sign_headers verb, url, headers, body
      case @mode
      when :cavage  then sign_cavage(verb, url, headers, body)
      when :rfc9421 then sign_rfc9421(verb, url, headers, body)
      else raise ArgumentError, "Unknown signing mode: #{@mode}"
      end
    end

    def sign_cavage verb, url, headers, body
      uri = URI.parse url.to_s
      headers = ensure_host headers, uri

      signer = Cavage::Signer.new key_id: @key_id, private_key: @private_key
      signer.sign method: verb.to_s.upcase, path: uri.request_uri, headers: headers, body: body
    end

    def sign_rfc9421 verb, url, headers, body
      uri = URI.parse url.to_s
      headers = ensure_host headers, uri

      components = @components || default_rfc9421_components(verb, body)

      signer = RFC9421::Signer.new(
        key:                @private_key,
        key_id:             @key_id,
        algorithm:          @algorithm,
        covered_components: components
      )
      signer.sign method: verb.to_s.upcase, url: url.to_s, headers: headers
    end

    def ensure_host headers, uri
      result = headers.dup
      result['Host'] ||= uri.host
      result
    end

    def default_rfc9421_components _verb, _body
      %w[@method @authority @path content-type]
    end

    def default_http
      require 'http'
      HTTP
    end
  end
end
