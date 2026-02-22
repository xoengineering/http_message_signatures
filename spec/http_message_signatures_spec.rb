RSpec.describe HTTPMessageSignatures do
  it 'has a version number' do
    expect(HTTPMessageSignatures::VERSION).not_to be_nil
  end

  it 'defines error classes' do
    expect(HTTPMessageSignatures::Error).to             be < StandardError
    expect(HTTPMessageSignatures::SigningError).to      be < HTTPMessageSignatures::Error
    expect(HTTPMessageSignatures::VerificationError).to be < HTTPMessageSignatures::Error
    expect(HTTPMessageSignatures::ParseError).to        be < HTTPMessageSignatures::Error
    expect(HTTPMessageSignatures::KeyError).to          be < HTTPMessageSignatures::Error
  end
end
