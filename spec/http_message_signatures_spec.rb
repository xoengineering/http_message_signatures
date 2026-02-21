RSpec.describe HttpMessageSignatures do
  it 'has a version number' do
    expect(HttpMessageSignatures::VERSION).not_to be_nil
  end

  it 'defines error classes' do
    expect(HttpMessageSignatures::Error).to             be < StandardError
    expect(HttpMessageSignatures::SigningError).to      be < HttpMessageSignatures::Error
    expect(HttpMessageSignatures::VerificationError).to be < HttpMessageSignatures::Error
    expect(HttpMessageSignatures::ParseError).to        be < HttpMessageSignatures::Error
    expect(HttpMessageSignatures::KeyError).to          be < HttpMessageSignatures::Error
  end
end
