module HttpMessageSignatures
  module Cavage
    # Builds the signing string for draft-cavage HTTP signatures.
    #
    # The signing string is a newline-separated list of "header: value" lines,
    # where the special pseudo-header `(request-target)` is the lowercase method
    # followed by a space and the request path.
    #
    # @example
    #   SigningString.build(
    #     method: "post",
    #     path: "/inbox",
    #     signed_headers: ["(request-target)", "host", "date"],
    #     headers: { "Host" => "example.com", "Date" => "Sun, 09 Feb 2025 07:30:00 GMT" }
    #   )
    #   # => "(request-target): post /inbox\nhost: example.com\ndate: Sun, 09 Feb 2025 07:30:00 GMT"
    module SigningString
      class << self
        # Build the signing string from the given request components.
        #
        # @param method [String] HTTP method
        # @param path [String] request path (e.g. "/inbox")
        # @param signed_headers [Array<String>] list of headers to include
        # @param headers [Hash] the request headers
        # @return [String] the signing string
        # @raise [SigningError] if a required header is missing
        def build method:, path:, signed_headers:, headers:
          normalized = normalize_headers headers

          signed_headers.map do |name|
            resolve_header name, method, path, normalized
          end.join("\n")
        end

        private

        def normalize_headers headers
          headers.transform_keys(&:downcase)
        end

        def resolve_header name, method, path, normalized_headers
          lowered = name.downcase

          if lowered == '(request-target)'
            "(request-target): #{method.downcase} #{path}"
          else
            value = normalized_headers[lowered]
            raise SigningError, "Missing required header: #{name}" unless value

            "#{lowered}: #{value}"
          end
        end
      end
    end
  end
end
