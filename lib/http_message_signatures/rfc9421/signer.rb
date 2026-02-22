require 'base64'

module HttpMessageSignatures
  module RFC9421
    # Signs HTTP messages per RFC 9421.
    #
    # @example
    #   signer = Signer.new(
    #     key: private_key,
    #     key_id: "my-key",
    #     algorithm: "ed25519",
    #     covered_components: %w[@method @authority @path content-type]
    #   )
    #   headers = signer.sign(
    #     method: "POST",
    #     url: "https://example.com/inbox",
    #     headers: { "Content-Type" => "application/json" }
    #   )
    class Signer
      # @param key [OpenSSL::PKey, String] Private key or shared secret
      # @param key_id [String] Key identifier for the keyid parameter
      # @param algorithm [String] Algorithm name (e.g. "ed25519", "rsa-pss-sha512")
      # @param covered_components [Array<String, ComponentIdentifier>] Components to sign
      # @param label [String] Signature label (default: "sig1")
      # @param tag [String, nil] Application-specific tag
      # @param expires_in [Integer, nil] Seconds until expiration
      # @param nonce [String, nil] Random nonce value
      # @param include_alg [Boolean] Include alg parameter (default: true)
      def initialize key:, key_id:, algorithm:, covered_components:, label: 'sig1', # rubocop:disable Metrics/ParameterLists
                     tag: nil, expires_in: nil, nonce: nil, include_alg: true
        @key         = key
        @key_id      = key_id
        @algorithm   = Algorithms.resolve algorithm
        @alg_name    = algorithm
        @components  = covered_components
        @label       = label
        @tag         = tag
        @expires_in  = expires_in
        @nonce       = nonce
        @include_alg = include_alg
      end

      # Sign an HTTP request.
      #
      # @return [Hash{String => String}] Headers with Signature-Input and Signature added
      def sign method:, url:, headers: {}
        sign_message method: method, url: url, headers: headers
      end

      # Sign an HTTP response.
      #
      # @return [Hash{String => String}] Headers with Signature-Input and Signature added
      def sign_response status:, headers: {}
        sign_message status: status, headers: headers
      end

      private

      def sign_message method: nil, url: nil, headers: {}, status: nil
        params = build_params
        base = build_base params, method: method, url: url, headers: headers, status: status

        signature_bytes = @algorithm.sign @key, base
        attach_headers headers, params, signature_bytes
      end

      def build_params
        metadata = { created: Time.now.to_i, keyid: @key_id }
        metadata[:alg] = @alg_name if @include_alg
        metadata[:expires] = metadata[:created] + @expires_in if @expires_in
        metadata[:nonce] = @nonce if @nonce
        metadata[:tag] = @tag if @tag

        SignatureParams.new components: @components, **metadata
      end

      def build_base params, method: nil, url: nil, headers: {}, status: nil
        SignatureBase.create(
          signature_params: params,
          method:           method,
          url:              url,
          headers:          headers,
          status:           status
        )
      end

      def attach_headers headers, params, signature_bytes
        encoded = Base64.strict_encode64 signature_bytes
        new_input = "#{@label}=#{params}"
        new_sig = "#{@label}=:#{encoded}:"

        result = headers.dup
        result['Signature-Input'] = append_dictionary_member result['Signature-Input'], new_input
        result['Signature'] = append_dictionary_member result['Signature'], new_sig
        result
      end

      def append_dictionary_member existing, new_member
        existing ? "#{existing}, #{new_member}" : new_member
      end
    end
  end
end
