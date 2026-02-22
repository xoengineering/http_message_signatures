require 'openssl'

RSpec.describe HTTPMessageSignatures::RFC9421::Algorithms do
  let(:data) { 'test data to sign' }

  describe '.resolve' do
    it 'resolves known algorithm names' do
      expect(described_class.resolve('rsa-pss-sha512')).to eq described_class::RsaPssSha512
      expect(described_class.resolve('rsa-v1_5-sha256')).to eq described_class::RsaV15Sha256
      expect(described_class.resolve('hmac-sha256')).to eq described_class::HmacSha256
      expect(described_class.resolve('ecdsa-p256-sha256')).to eq described_class::EcdsaP256Sha256
      expect(described_class.resolve('ecdsa-p384-sha384')).to eq described_class::EcdsaP384Sha384
      expect(described_class.resolve('ed25519')).to eq described_class::Ed25519
    end

    it 'raises for unknown algorithms' do
      expect { described_class.resolve('unknown') }
        .to raise_error HTTPMessageSignatures::ParseError, /Unknown algorithm/
    end
  end

  describe 'RsaPssSha512' do
    let(:key) { OpenSSL::PKey::RSA.generate 2048 }

    it 'signs and verifies' do
      sig = described_class::RsaPssSha512.sign key, data
      expect(described_class::RsaPssSha512.verify(key, sig, data)).to be true
    end

    it 'rejects tampered data' do
      sig = described_class::RsaPssSha512.sign key, data
      expect(described_class::RsaPssSha512.verify(key, sig, 'tampered')).to be false
    end
  end

  describe 'RsaV15Sha256' do
    let(:key) { OpenSSL::PKey::RSA.generate 2048 }

    it 'signs and verifies' do
      sig = described_class::RsaV15Sha256.sign key, data
      expect(described_class::RsaV15Sha256.verify(key, sig, data)).to be true
    end

    it 'rejects tampered data' do
      sig = described_class::RsaV15Sha256.sign key, data
      expect(described_class::RsaV15Sha256.verify(key, sig, 'tampered')).to be false
    end
  end

  describe 'HmacSha256' do
    let(:key) { OpenSSL::Random.random_bytes 32 }

    it 'signs and verifies' do
      sig = described_class::HmacSha256.sign key, data
      expect(described_class::HmacSha256.verify(key, sig, data)).to be true
    end

    it 'rejects tampered data' do
      sig = described_class::HmacSha256.sign key, data
      expect(described_class::HmacSha256.verify(key, sig, 'tampered')).to be false
    end

    it 'rejects wrong key' do
      sig = described_class::HmacSha256.sign key, data
      other_key = OpenSSL::Random.random_bytes 32
      expect(described_class::HmacSha256.verify(other_key, sig, data)).to be false
    end
  end

  describe 'EcdsaP256Sha256' do
    let(:key) { OpenSSL::PKey::EC.generate 'prime256v1' }

    it 'signs and verifies' do
      sig = described_class::EcdsaP256Sha256.sign key, data
      expect(sig.bytesize).to eq 64
      expect(described_class::EcdsaP256Sha256.verify(key, sig, data)).to be true
    end

    it 'rejects tampered data' do
      sig = described_class::EcdsaP256Sha256.sign key, data
      expect(described_class::EcdsaP256Sha256.verify(key, sig, 'tampered')).to be false
    end
  end

  describe 'EcdsaP384Sha384' do
    let(:key) { OpenSSL::PKey::EC.generate 'secp384r1' }

    it 'signs and verifies' do
      sig = described_class::EcdsaP384Sha384.sign key, data
      expect(sig.bytesize).to eq 96
      expect(described_class::EcdsaP384Sha384.verify(key, sig, data)).to be true
    end

    it 'rejects tampered data' do
      sig = described_class::EcdsaP384Sha384.sign key, data
      expect(described_class::EcdsaP384Sha384.verify(key, sig, 'tampered')).to be false
    end
  end

  describe 'Ed25519' do
    let(:key) { OpenSSL::PKey.generate_key 'ED25519' }

    it 'signs and verifies' do
      sig = described_class::Ed25519.sign key, data
      expect(sig.bytesize).to eq 64
      expect(described_class::Ed25519.verify(key, sig, data)).to be true
    end

    it 'rejects tampered data' do
      sig = described_class::Ed25519.sign key, data
      expect(described_class::Ed25519.verify(key, sig, 'tampered')).to be false
    end
  end
end
