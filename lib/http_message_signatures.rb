require 'starry'
require 'strscan'

require_relative 'http_message_signatures/version'
require_relative 'http_message_signatures/errors'
require_relative 'http_message_signatures/keys'
require_relative 'http_message_signatures/cavage/signature_header'
require_relative 'http_message_signatures/cavage/signing_string'
require_relative 'http_message_signatures/cavage/signer'
require_relative 'http_message_signatures/cavage/verifier'
require_relative 'http_message_signatures/rfc9421/component_identifier'
require_relative 'http_message_signatures/rfc9421/component_resolver'
require_relative 'http_message_signatures/rfc9421/signature_params'
require_relative 'http_message_signatures/rfc9421/signature_base'
require_relative 'http_message_signatures/rfc9421/algorithms'
require_relative 'http_message_signatures/rfc9421/signer'
require_relative 'http_message_signatures/rfc9421/verifier'
require_relative 'http_message_signatures/rack_middleware'
require_relative 'http_message_signatures/http_signer'

# HTTP Message Signatures for the Fediverse
#
# Sign and verify HTTP messages using draft-cavage (legacy Fediverse standard)
# and RFC 9421 (the final HTTP Message Signatures standard).
#
# @example Signing a request (draft-cavage)
#   signer = HTTPMessageSignatures::CavageSigner.new(key_id: 'https://example.com/actor#main-key', private_key: key)
#   headers = signer.sign(method: 'POST', url: 'https://remote.example/inbox', headers: headers, body: body)
#
# @example Verifying a request (draft-cavage)
#   verifier = HTTPMessageSignatures::CavageVerifier.new
#   result = verifier.verify(method: 'POST', url: '/inbox', headers: headers, body: body) { |key_id| fetch_key(key_id) }
module HTTPMessageSignatures
end
