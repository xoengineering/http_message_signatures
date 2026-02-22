require 'openssl'

RSpec.describe HTTPMessageSignatures::RFC9421::Verifier do
  let(:verifier) { described_class.new }

  describe '#verify' do
    context 'with Ed25519' do
      let(:key) { OpenSSL::PKey.generate_key 'ED25519' }

      it 'verifies a valid signature' do
        signer = HTTPMessageSignatures::RFC9421::Signer.new(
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
        signer = HTTPMessageSignatures::RFC9421::Signer.new(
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
        signer = HTTPMessageSignatures::RFC9421::Signer.new(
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
        signer = HTTPMessageSignatures::RFC9421::Signer.new(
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
        signer = HTTPMessageSignatures::RFC9421::Signer.new(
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
        signer = HTTPMessageSignatures::RFC9421::Signer.new(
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
      end.to raise_error HTTPMessageSignatures::ParseError, /Missing Signature-Input/
    end

    it 'raises for missing Signature header' do
      expect do
        verifier.verify(
          method:  'GET',
          url:     'https://example.com/',
          headers: { 'Signature-Input' => 'sig1=();created=123;keyid="k";alg="ed25519"' }
        ) { |_key_id, _alg| 'unused' }
      end.to raise_error HTTPMessageSignatures::ParseError, /Missing Signature/
    end

    it 'verifies by specific label' do
      key = OpenSSL::PKey.generate_key 'ED25519'
      signer = HTTPMessageSignatures::RFC9421::Signer.new(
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

  describe '#verify_all' do
    let(:ed_key) { OpenSSL::PKey.generate_key 'ED25519' }
    let(:rsa_key) { OpenSSL::PKey::RSA.generate 2048 }

    it 'verifies multiple signatures on a single message' do
      signer_a = HTTPMessageSignatures::RFC9421::Signer.new(
        key:                ed_key,
        key_id:             'ed-key',
        algorithm:          'ed25519',
        covered_components: %w[@method @authority],
        label:              'sig1'
      )

      signer_b = HTTPMessageSignatures::RFC9421::Signer.new(
        key:                rsa_key,
        key_id:             'rsa-key',
        algorithm:          'rsa-pss-sha512',
        covered_components: %w[@method @authority content-type],
        label:              'proxy-sig'
      )

      signed = signer_a.sign(
        method:  'POST',
        url:     'https://example.com/inbox',
        headers: { 'Content-Type' => 'application/json' }
      )
      signed = signer_b.sign method: 'POST', url: 'https://example.com/inbox', headers: signed

      results = verifier.verify_all(
        method:  'POST',
        url:     'https://example.com/inbox',
        headers: signed
      ) { |key_id, _alg| key_id == 'ed-key' ? ed_key : rsa_key }

      expect(results.length).to eq 2
      expect(results.all?(&:verified)).to be true
      expect(results.map(&:label)).to eq %w[sig1 proxy-sig]
    end
  end

  describe '#labels' do
    it 'lists all signature labels' do
      ed_key = OpenSSL::PKey.generate_key 'ED25519'
      rsa_key = OpenSSL::PKey::RSA.generate 2048

      signer_a = HTTPMessageSignatures::RFC9421::Signer.new(
        key: ed_key, key_id: 'ed-key', algorithm: 'ed25519',
        covered_components: %w[@method], label: 'sig1'
      )
      signer_b = HTTPMessageSignatures::RFC9421::Signer.new(
        key: rsa_key, key_id: 'rsa-key', algorithm: 'rsa-pss-sha512',
        covered_components: %w[@method], label: 'sig2'
      )

      signed = signer_a.sign method: 'GET', url: 'https://example.com/', headers: {}
      signed = signer_b.sign method: 'GET', url: 'https://example.com/', headers: signed

      expect(verifier.labels(signed)).to eq %w[sig1 sig2]
    end

    it 'returns empty array for unsigned messages' do
      expect(verifier.labels({})).to eq []
    end
  end
end
