RSpec.describe HTTPMessageSignatures::Cavage::SignatureHeader do
  describe '.parse' do
    it 'parses a standard Mastodon-style Signature header' do
      header = 'keyId="https://mastodon.social/users/alice#main-key",' \
               'algorithm="rsa-sha256",' \
               'headers="(request-target) host date digest content-type",' \
               'signature="base64encodedvalue=="'

      parsed = described_class.parse header

      expect(parsed.key_id).to    eq 'https://mastodon.social/users/alice#main-key'
      expect(parsed.algorithm).to eq 'rsa-sha256'
      expect(parsed.headers).to   eq %w[(request-target) host date digest content-type]
      expect(parsed.signature).to eq 'base64encodedvalue=='
    end

    it 'defaults headers to ["date"] when not specified' do
      header = 'keyId="https://example.com/key",' \
               'algorithm="rsa-sha256",' \
               'signature="abc123=="'

      parsed = described_class.parse header

      expect(parsed.headers).to eq %w[date]
    end

    it 'handles hs2019 algorithm alias' do
      header = 'keyId="https://example.com/key",' \
               'algorithm="hs2019",' \
               'headers="(request-target) host date",' \
               'signature="abc123=="'

      parsed = described_class.parse header

      expect(parsed.algorithm).to eq 'hs2019'
    end

    it 'raises ParseError for missing keyId' do
      header = 'algorithm="rsa-sha256",signature="abc=="'

      expect { described_class.parse header }
        .to raise_error HTTPMessageSignatures::ParseError, /keyId/
    end

    it 'raises ParseError for missing signature' do
      header = 'keyId="https://example.com/key",algorithm="rsa-sha256"'

      expect { described_class.parse header }
        .to raise_error HTTPMessageSignatures::ParseError, /signature/
    end

    it 'raises ParseError for empty header' do
      expect { described_class.parse '' }
        .to raise_error HTTPMessageSignatures::ParseError
    end

    it 'handles values with commas inside quotes' do
      header = 'keyId="https://example.com/key,extra",' \
               'algorithm="rsa-sha256",' \
               'signature="abc=="'

      parsed = described_class.parse header

      expect(parsed.key_id).to eq 'https://example.com/key,extra'
    end

    it 'strips Pleroma node-http-signatures "Signature " prefix' do
      header = 'Signature keyId="https://pleroma.example/users/bob#main-key",' \
               'algorithm="rsa-sha256",' \
               'headers="(request-target) host date",' \
               'signature="abc123=="'

      parsed = described_class.parse header

      expect(parsed.key_id).to eq 'https://pleroma.example/users/bob#main-key'
    end

    it 'handles values with escaped quotes' do
      header = 'keyId="https://example.com/key",' \
               'algorithm="rsa-sha256",' \
               'headers="(request-target) host date",' \
               'signature="abc+def/ghi=="'

      parsed = described_class.parse header

      expect(parsed.signature).to eq 'abc+def/ghi=='
    end
  end

  describe '#to_s' do
    it 'serializes back to a valid Signature header string' do
      sig = described_class.new key_id:    'https://example.com/users/alice#main-key',
                                algorithm: 'rsa-sha256',
                                headers:   %w[(request-target) host date digest content-type],
                                signature: 'base64value=='

      result = sig.to_s

      expect(result).to include 'keyId="https://example.com/users/alice#main-key"'
      expect(result).to include 'algorithm="rsa-sha256"'
      expect(result).to include 'headers="(request-target) host date digest content-type"'
      expect(result).to include 'signature="base64value=="'
    end

    it 'round-trips through parse' do
      original = 'keyId="https://example.com/key",' \
                 'algorithm="rsa-sha256",' \
                 'headers="(request-target) host date",' \
                 'signature="abc123=="'

      parsed = described_class.parse original

      expect(described_class.parse(parsed.to_s).key_id).to    eq parsed.key_id
      expect(described_class.parse(parsed.to_s).signature).to eq parsed.signature
    end
  end
end
