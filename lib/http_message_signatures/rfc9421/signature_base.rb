module HTTPMessageSignatures
  module RFC9421
    # Constructs the signature base string per RFC 9421 Section 2.5.
    #
    # The signature base is an ASCII string containing the canonicalized HTTP
    # message components covered by the signature, ending with the serialized
    # @signature-params line.
    #
    # @example
    #   base = SignatureBase.create(
    #     signature_params: params,
    #     method: "POST",
    #     url: "https://example.com/foo",
    #     headers: { "content-type" => "application/json" }
    #   )
    class SignatureBase
      # Build the signature base string.
      #
      # @param signature_params [SignatureParams] The signature parameters
      # @param headers [Hash{String => String}] HTTP headers
      # @param method [String, nil] HTTP method
      # @param status [Integer, nil] HTTP response status code
      # @param url [String, URI, nil] Full request URL
      # @return [String] The signature base string
      # @raise [ParseError] If any component cannot be resolved
      def self.create signature_params:, headers: {}, method: nil, status: nil, url: nil
        resolver = ComponentResolver.new headers: headers, method: method, status: status, url: url

        seen = {}
        lines = []

        signature_params.components.each do |component|
          identifier = serialize_identifier component

          raise ParseError, "Duplicate component identifier: #{identifier}" if seen[identifier]

          seen[identifier] = true

          value = resolver.resolve component
          lines << "#{identifier}: #{value}"
        end

        lines << "\"@signature-params\": #{signature_params}"
        lines.join "\n"
      end

      class << self
        private

        def serialize_identifier component
          case component
          when ComponentIdentifier
            component.to_s
          else
            "\"#{component}\""
          end
        end
      end
    end
  end
end
