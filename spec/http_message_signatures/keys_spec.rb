RSpec.describe HTTPMessageSignatures::Keys do
  describe '.generate_rsa' do
    it 'generates a 2048-bit RSA key by default' do
      key = described_class.generate_rsa
      expect(key).to be_a OpenSSL::PKey::RSA
      expect(key.n.num_bits).to eq 2048
    end

    it 'generates a key with a custom bit size' do
      key = described_class.generate_rsa bits: 4096
      expect(key).to be_a OpenSSL::PKey::RSA
      expect(key.n.num_bits).to eq 4096
    end

    it 'can sign and verify' do
      key = described_class.generate_rsa
      sig = key.sign 'SHA256', 'hello'
      expect(key.public_key.verify('SHA256', sig, 'hello')).to be true
    end
  end

  describe '.generate_ed25519' do
    it 'generates an Ed25519 key' do
      key = described_class.generate_ed25519
      expect(key.oid).to eq 'ED25519'
    end

    it 'can sign and verify' do
      key = described_class.generate_ed25519
      sig = key.sign nil, 'hello'
      pub = OpenSSL::PKey.read key.public_to_pem
      expect(pub.verify(nil, sig, 'hello')).to be true
    end
  end

  describe '.parse_private_key' do
    it 'parses an RSA private key PEM' do
      key = OpenSSL::PKey::RSA.generate 2048
      parsed = described_class.parse_private_key key.to_pem
      expect(parsed).to be_a OpenSSL::PKey::RSA
      expect(parsed.private?).to be true
    end

    it 'parses an Ed25519 private key PEM' do
      key = OpenSSL::PKey.generate_key 'ED25519'
      parsed = described_class.parse_private_key key.private_to_pem
      expect(parsed.oid).to eq 'ED25519'
    end

    it 'raises KeyError for garbage input' do
      expect { described_class.parse_private_key 'not a key' }
        .to raise_error HTTPMessageSignatures::KeyError, /Cannot parse private key/
    end
  end

  describe '.parse_public_key' do
    it 'parses an RSA public key PEM' do
      key = OpenSSL::PKey::RSA.generate 2048
      parsed = described_class.parse_public_key key.public_key.to_pem
      expect(parsed).to be_a OpenSSL::PKey::RSA
    end

    it 'parses an Ed25519 public key PEM' do
      key = OpenSSL::PKey.generate_key 'ED25519'
      parsed = described_class.parse_public_key key.public_to_pem
      expect(parsed.oid).to eq 'ED25519'
    end

    it 'raises KeyError for garbage input' do
      expect { described_class.parse_public_key 'not a key' }
        .to raise_error HTTPMessageSignatures::KeyError, /Cannot parse public key/
    end
  end

  describe '.to_pem' do
    it 'exports an RSA public key' do
      key = OpenSSL::PKey::RSA.generate 2048
      pem = described_class.to_pem key
      expect(pem).to include 'BEGIN PUBLIC KEY'
    end

    it 'exports an RSA private key' do
      key = OpenSSL::PKey::RSA.generate 2048
      pem = described_class.to_pem key, private_key: true
      expect(pem).to include 'PRIVATE KEY'
    end

    it 'exports an Ed25519 public key' do
      key = OpenSSL::PKey.generate_key 'ED25519'
      pem = described_class.to_pem key
      expect(pem).to include 'BEGIN PUBLIC KEY'
    end

    it 'round-trips through PEM' do
      key = described_class.generate_rsa
      pem = described_class.to_pem key, private_key: true
      parsed = described_class.parse_private_key pem
      sig = parsed.sign 'SHA256', 'data'
      expect(key.public_key.verify('SHA256', sig, 'data')).to be true
    end
  end
end
