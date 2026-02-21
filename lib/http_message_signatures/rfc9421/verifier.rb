require 'base64'
require 'starry'

module HttpMessageSignatures
  module RFC9421
    # Verifies HTTP message signatures per RFC 9421.
    #
    # @example
    #   verifier = Verifier.new
    #   result = verifier.verify(
    #     method: "POST",
    #     url: "https://example.com/inbox",
    #     headers: headers
    #   ) { |key_id, algorithm| fetch_key(key_id) }
    class Verifier
      # Verification result with structured data.
      Result = Struct.new :verified, :label, :key_id, :algorithm, :components, keyword_init: true

      # Verify a signed HTTP request.
      #
      # @yield [key_id, algorithm] Block to resolve the public key or shared secret
      # @return [Result]
      # @raise [ParseError] If headers are missing or malformed
      def verify method:, url:, headers:, label: nil, &key_resolver
        verify_message method: method, url: url, headers: headers, label: label, &key_resolver
      end

      # Verify a signed HTTP response.
      #
      # @yield [key_id, algorithm] Block to resolve the public key
      # @return [Result]
      def verify_response status:, headers:, label: nil, &key_resolver
        verify_message status: status, headers: headers, label: label, &key_resolver
      end

      # List all signature labels present in the headers.
      #
      # @param headers [Hash{String => String}] HTTP headers
      # @return [Array<String>] Signature labels
      def labels headers
        normalized = headers.transform_keys(&:downcase)
        sig_input_raw = normalized['signature-input']
        return [] unless sig_input_raw

        SignatureParams.parse_dictionary(sig_input_raw).keys
      end

      # Verify all signatures on a request.
      #
      # @yield [key_id, algorithm] Block to resolve keys
      # @return [Array<Result>]
      def verify_all method:, url:, headers:, &key_resolver
        labels(headers).map do |label|
          verify method: method, url: url, headers: headers, label: label, &key_resolver
        end
      end

      private

      def verify_message method: nil, url: nil, headers: {}, status: nil, label: nil
        params, signature_bytes, label = parse_signature_headers headers, label

        key = yield params.keyid, params.alg
        alg = Algorithms.resolve params.alg

        base = SignatureBase.create(
          signature_params: params,
          method:           method,
          url:              url,
          headers:          headers,
          status:           status
        )

        verified = alg.verify key, signature_bytes, base

        Result.new verified: verified, label: label, key_id: params.keyid,
                   algorithm: params.alg, components: params.components
      end

      def parse_signature_headers headers, label
        normalized = headers.transform_keys(&:downcase)

        sig_input_raw = normalized['signature-input']
        sig_raw       = normalized['signature']
        raise ParseError, 'Missing Signature-Input header' unless sig_input_raw
        raise ParseError, 'Missing Signature header' unless sig_raw

        sig_input_dict = SignatureParams.parse_dictionary sig_input_raw
        sig_dict       = Starry.parse_dictionary sig_raw

        label ||= sig_input_dict.keys.first
        raise ParseError, "No signature found with label: #{label}" unless sig_input_dict.key? label

        params = sig_input_dict[label]
        signature_bytes = extract_signature_bytes sig_dict, sig_raw, label

        [params, signature_bytes, label]
      end

      def extract_signature_bytes sig_dict, sig_raw, label
        sig_entry = sig_dict[label]
        raise ParseError, "No signature value for label: #{label}" unless sig_entry

        sig_value = sig_entry.is_a?(Starry::Item) ? sig_entry.value : sig_entry
        return sig_value if sig_value.is_a?(String) && sig_value.encoding == Encoding::ASCII_8BIT

        # Fallback: manually extract base64 from the raw header
        pattern = %r{#{Regexp.escape(label)}=:([A-Za-z0-9+/=]+):}
        raise ParseError, "Cannot extract signature bytes for label: #{label}" unless sig_raw =~ pattern

        Base64.strict_decode64 ::Regexp.last_match(1)
      end
    end
  end
end
