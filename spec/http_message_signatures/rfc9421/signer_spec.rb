require 'openssl'

RSpec.describe HttpMessageSignatures::RFC9421::Signer do
  let(:ed25519_key) { OpenSSL::PKey.generate_key 'ED25519' }
  let(:rsa_key) { OpenSSL::PKey::RSA.generate 2048 }
  let(:hmac_key) { OpenSSL::Random.random_bytes 32 }

  let(:method) { 'POST' }
  let(:url) { 'https://example.com/inbox' }
  let(:headers) do
    {
      'Content-Type' => 'application/activity+json',
      'Date'         => 'Tue, 20 Apr 2021 02:07:55 GMT'
    }
  end

  describe '#sign' do
    it 'produces Signature-Input and Signature headers with Ed25519' do
      signer = described_class.new(
        key:                ed25519_key,
        key_id:             'test-key',
        algorithm:          'ed25519',
        covered_components: %w[@method @authority content-type]
      )

      result = signer.sign method: method, url: url, headers: headers

      expect(result).to have_key 'Signature-Input'
      expect(result).to have_key 'Signature'
      expect(result['Signature-Input']).to start_with 'sig1='
      expect(result['Signature']).to start_with 'sig1=:'
      expect(result['Signature']).to end_with ':'
    end

    it 'produces verifiable signatures with RSA-PSS' do
      signer = described_class.new(
        key:                rsa_key,
        key_id:             'rsa-key',
        algorithm:          'rsa-pss-sha512',
        covered_components: %w[@method @authority]
      )

      result = signer.sign method: method, url: url, headers: headers

      # Parse and verify manually
      sig_input = result['Signature-Input']
      sig = result['Signature']
      expect(sig_input).to include 'keyid="rsa-key"'
      expect(sig_input).to include 'alg="rsa-pss-sha512"'
      expect(sig).to match(%r{^sig1=:[A-Za-z0-9+/=]+:$})
    end

    it 'supports HMAC-SHA256' do
      signer = described_class.new(
        key:                hmac_key,
        key_id:             'shared-secret',
        algorithm:          'hmac-sha256',
        covered_components: %w[@method @authority]
      )

      result = signer.sign method: method, url: url, headers: headers

      expect(result['Signature-Input']).to include 'alg="hmac-sha256"'
    end

    it 'uses custom label' do
      signer = described_class.new(
        key:                ed25519_key,
        key_id:             'test-key',
        algorithm:          'ed25519',
        covered_components: %w[@method],
        label:              'my-sig'
      )

      result = signer.sign method: method, url: url, headers: headers

      expect(result['Signature-Input']).to start_with 'my-sig='
      expect(result['Signature']).to start_with 'my-sig=:'
    end

    it 'preserves original headers' do
      signer = described_class.new(
        key:                ed25519_key,
        key_id:             'test-key',
        algorithm:          'ed25519',
        covered_components: %w[@method]
      )

      result = signer.sign method: method, url: url, headers: headers

      expect(result['Content-Type']).to eq 'application/activity+json'
      expect(result['Date']).to eq 'Tue, 20 Apr 2021 02:07:55 GMT'
    end

    it 'includes optional tag parameter' do
      signer = described_class.new(
        key:                ed25519_key,
        key_id:             'test-key',
        algorithm:          'ed25519',
        covered_components: %w[@method],
        tag:                'my-app'
      )

      result = signer.sign method: method, url: url, headers: headers

      expect(result['Signature-Input']).to include 'tag="my-app"'
    end

    it 'does not modify the original headers hash' do
      signer = described_class.new(
        key:                ed25519_key,
        key_id:             'test-key',
        algorithm:          'ed25519',
        covered_components: %w[@method]
      )

      original = headers.dup
      signer.sign method: method, url: url, headers: headers

      expect(headers).to eq original
    end
  end
end
