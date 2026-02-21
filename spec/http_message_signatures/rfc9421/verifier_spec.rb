require 'openssl'

RSpec.describe HttpMessageSignatures::RFC9421::Verifier do
  let(:verifier) { described_class.new }

  describe '#verify' do
    context 'with Ed25519' do
      let(:key) { OpenSSL::PKey.generate_key 'ED25519' }

      it 'verifies a valid signature' do
        signer = HttpMessageSignatures::RFC9421::Signer.new(
          key:                key,
          key_id:             'ed-key',
          algorithm:          'ed25519',
          covered_components: %w[@method @authority content-type]
        )

        signed_headers = signer.sign(
          method:  'POST',
          url:     'https://example.com/inbox',
          headers: { 'Content-Type' => 'application/json' }
        )

        result = verifier.verify(
          method:  'POST',
          url:     'https://example.com/inbox',
          headers: signed_headers
        ) { |_key_id, _alg| key }

        expect(result.verified).to be true
        expect(result.key_id).to eq 'ed-key'
        expect(result.algorithm).to eq 'ed25519'
        expect(result.label).to eq 'sig1'
      end

      it 'rejects tampered headers' do
        signer = HttpMessageSignatures::RFC9421::Signer.new(
          key:                key,
          key_id:             'ed-key',
          algorithm:          'ed25519',
          covered_components: %w[@method @authority content-type]
        )

        signed_headers = signer.sign(
          method:  'POST',
          url:     'https://example.com/inbox',
          headers: { 'Content-Type' => 'application/json' }
        )

        signed_headers['Content-Type'] = 'text/plain'

        result = verifier.verify(
          method:  'POST',
          url:     'https://example.com/inbox',
          headers: signed_headers
        ) { |_key_id, _alg| key }

        expect(result.verified).to be false
      end
    end

    context 'with RSA-PSS-SHA512' do
      let(:key) { OpenSSL::PKey::RSA.generate 2048 }

      it 'verifies a valid signature' do
        signer = HttpMessageSignatures::RFC9421::Signer.new(
          key:                key,
          key_id:             'rsa-key',
          algorithm:          'rsa-pss-sha512',
          covered_components: %w[@method @authority @path]
        )

        signed_headers = signer.sign(
          method:  'POST',
          url:     'https://example.com/inbox',
          headers: {}
        )

        result = verifier.verify(
          method:  'POST',
          url:     'https://example.com/inbox',
          headers: signed_headers
        ) { |_key_id, _alg| key }

        expect(result.verified).to be true
      end
    end

    context 'with HMAC-SHA256' do
      let(:key) { OpenSSL::Random.random_bytes 32 }

      it 'verifies with shared secret' do
        signer = HttpMessageSignatures::RFC9421::Signer.new(
          key:                key,
          key_id:             'shared-key',
          algorithm:          'hmac-sha256',
          covered_components: %w[@method @authority]
        )

        signed_headers = signer.sign(
          method:  'GET',
          url:     'https://example.com/api/data',
          headers: {}
        )

        result = verifier.verify(
          method:  'GET',
          url:     'https://example.com/api/data',
          headers: signed_headers
        ) { |_key_id, _alg| key }

        expect(result.verified).to be true
      end

      it 'rejects wrong key' do
        signer = HttpMessageSignatures::RFC9421::Signer.new(
          key:                key,
          key_id:             'shared-key',
          algorithm:          'hmac-sha256',
          covered_components: %w[@method @authority]
        )

        signed_headers = signer.sign(
          method:  'GET',
          url:     'https://example.com/api/data',
          headers: {}
        )

        wrong_key = OpenSSL::Random.random_bytes 32

        result = verifier.verify(
          method:  'GET',
          url:     'https://example.com/api/data',
          headers: signed_headers
        ) { |_key_id, _alg| wrong_key }

        expect(result.verified).to be false
      end
    end

    context 'with ECDSA-P256-SHA256' do
      let(:key) { OpenSSL::PKey::EC.generate 'prime256v1' }

      it 'verifies a valid signature' do
        signer = HttpMessageSignatures::RFC9421::Signer.new(
          key:                key,
          key_id:             'ec-key',
          algorithm:          'ecdsa-p256-sha256',
          covered_components: %w[@method @authority]
        )

        signed_headers = signer.sign(
          method:  'POST',
          url:     'https://example.com/inbox',
          headers: {}
        )

        result = verifier.verify(
          method:  'POST',
          url:     'https://example.com/inbox',
          headers: signed_headers
        ) { |_key_id, _alg| key }

        expect(result.verified).to be true
      end
    end

    it 'raises for missing Signature-Input header' do
      expect do
        verifier.verify(
          method:  'GET',
          url:     'https://example.com/',
          headers: { 'Signature' => 'sig1=:abc=:' }
        ) { |_key_id, _alg| 'unused' }
      end.to raise_error HttpMessageSignatures::ParseError, /Missing Signature-Input/
    end

    it 'raises for missing Signature header' do
      expect do
        verifier.verify(
          method:  'GET',
          url:     'https://example.com/',
          headers: { 'Signature-Input' => 'sig1=();created=123;keyid="k";alg="ed25519"' }
        ) { |_key_id, _alg| 'unused' }
      end.to raise_error HttpMessageSignatures::ParseError, /Missing Signature/
    end

    it 'verifies by specific label' do
      key = OpenSSL::PKey.generate_key 'ED25519'
      signer = HttpMessageSignatures::RFC9421::Signer.new(
        key:                key,
        key_id:             'ed-key',
        algorithm:          'ed25519',
        covered_components: %w[@method],
        label:              'custom-label'
      )

      signed_headers = signer.sign(
        method:  'GET',
        url:     'https://example.com/',
        headers: {}
      )

      result = verifier.verify(
        method:  'GET',
        url:     'https://example.com/',
        headers: signed_headers,
        label:   'custom-label'
      ) { |_key_id, _alg| key }

      expect(result.verified).to be true
      expect(result.label).to eq 'custom-label'
    end
  end
end
