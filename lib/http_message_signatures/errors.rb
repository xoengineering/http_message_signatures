module HTTPMessageSignatures
  # Base error class for all HTTP Message Signatures errors
  class Error < StandardError; end

  # Raised when signing a request fails
  class SigningError < Error; end

  # Raised when verification of a signature fails
  class VerificationError < Error; end

  # Raised when parsing a Signature header fails
  class ParseError < Error; end

  # Raised when a required key is missing or invalid
  class KeyError < Error; end
end
