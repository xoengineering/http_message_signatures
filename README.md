# HTTP Message Signatures

Sign and verify HTTP messages for the Fediverse.

Supports [draft-cavage-http-signatures](https://datatracker.ietf.org/doc/html/draft-cavage-http-signatures)
(the legacy standard used by Mastodon, Pleroma, PeerTube, etc.)
and [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html)
(the final HTTP Message Signatures standard).

## Features

- Framework agnostic — Works with any Ruby framework or plain scripts
- Draft-Cavage       — Sign and verify using the legacy Fediverse standard
- RFC 9421           — Sign and verify using the final standard
- Key helpers        — Generate and parse RSA and Ed25519 keys
- Rack middleware    — Automatic signature verification for incoming requests
- HTTP.rb client     — Automatic signature signing for outgoing requests
- Algorithms         — RSA-PSS-SHA512, RSA-V1.5-SHA256, HMAC-SHA256, ECDSA-P256, ECDSA-P384, Ed25519
- Interop            — Workarounds for Pleroma, PeerTube, etc based on Mastodon's prior art

## Installation

Add this line to your application's Gemfile:

```ruby
gem 'http_message_signatures'
```

And then execute:

```sh
bundle install
```

Or install it yourself as:

```ruby
gem install http_message_signatures
```

## Usage

### Key Management

Generate keys:

```ruby
# Generate an RSA key pair (default 2048-bit)
rsa_key = HTTPMessageSignatures::Keys.generate_rsa

# Generate an Ed25519 key pair
ed_key = HTTPMessageSignatures::Keys.generate_ed25519
```

Parse PEM keys:

```ruby
private_key = HTTPMessageSignatures::Keys.parse_private_key File.read('private.pem')
public_key  = HTTPMessageSignatures::Keys.parse_public_key  File.read('public.pem')
```

Export to PEM:

```ruby
HTTPMessageSignatures::Keys.to_pem key                    # => public PEM
HTTPMessageSignatures::Keys.to_pem key, private_key: true # => private PEM
```

### Draft-Cavage (Legacy Fediverse)

This is what Mastodon, Pleroma, PeerTube, and most Fediverse software uses today.

#### Signing a request

```ruby
signer = HTTPMessageSignatures::Cavage::Signer.new(
  key_id:      'https://example.com/users/alice#main-key',
  private_key: private_key
)

headers = signer.sign(
  method:  'POST',
  path:    '/inbox',
  headers: {
    'Host'         => 'remote.example',
    'Content-Type' => 'application/activity+json'
  },
  body:    '{"type":"Follow"}'
)
# Returns a new hash with Signature, Date, and Digest headers added
```

#### Verifying a request

```ruby
verifier = HTTPMessageSignatures::Cavage::Verifier.new

result = verifier.verify(
  method:  'POST',
  path:    '/inbox',
  headers: request_headers,
  body:    request_body
) { |key_id| fetch_public_key(key_id) }
# => true or false
```

The verifier handles interop quirks:
- Mastodon's query-string-stripping from (`request-target`)
- Configurable clock skew (default 12 hours, `clock_skew: nil` to disable)
- Multiple digest format parsing

### RFC 9421 (Final Standard)

The modern standard with broader algorithm support,
multiple signatures, and explicit component coverage.

#### Signing a request

```ruby
signer = HTTPMessageSignatures::RFC9421::Signer.new(
  key:                private_key,
  key_id:             'my-key-id',
  algorithm:          'ed25519',
  covered_components: %w[@method @authority @path content-type]
)

headers = signer.sign(
  method:  'POST',
  url:     'https://remote.example/inbox',
  headers: { 'Content-Type' => 'application/activity+json' }
)
# Returns a new hash with Signature-Input and Signature headers added
```

Optional parameters:

```ruby
signer = HTTPMessageSignatures::RFC9421::Signer.new(
  key:                private_key,
  key_id:             'my-key-id',
  algorithm:          'rsa-pss-sha512',
  covered_components: %w[@method @authority @path],
  label:              'my-sig',     # default: 'sig1'
  tag:                'my-app',     # application-specific tag
  expires_in:         300,          # seconds until expiration
  nonce:              SecureRandom.hex(16)
)
```

#### Signing a response

```ruby
headers = signer.sign_response(
  status:  200,
  headers: { 'Content-Type' => 'application/json' }
)
```

#### Verifying a request

```ruby
verifier = HTTPMessageSignatures::RFC9421::Verifier.new

result = verifier.verify(
  method:  'POST',
  url:     'https://example.com/inbox',
  headers: request_headers
) { |key_id, algorithm| fetch_public_key key_id }

result.verified   # => true or false
result.key_id     # => 'my-key-id'
result.algorithm  # => 'ed25519'
result.label      # => 'sig1'
result.components # => ['@method', '@authority', ...]
```

#### Multiple signatures

A message can carry multiple independent signatures:

```ruby
# Sign with two different keys
headers = signer_one.sign method: 'POST', url: url, headers: headers
headers = signer_two.sign method: 'POST', url: url, headers: headers

# Verify all signatures at once
results = verifier.verify_all(
  method:  'POST',
  url:     url,
  headers: headers
) { |key_id, algorithm| fetch_key key_id }

results.each { puts "#{it.label}: #{it.verified}" }

# Or list available labels
verifier.labels headers # => ['sig1', 'sig2']
```

### Rack Middleware

Automatically verify signatures on incoming requests:

```ruby
# config.ru
use HTTPMessageSignatures::RackMiddleware do |key_id|
  fetch_public_key key_id
end
```

With options:

```ruby
use HTTPMessageSignatures::RackMiddleware,
    paths:      ['/inbox'],
    clock_skew: 300,
    on_failure: ->(_env, _error) { [403, {}, ['Forbidden']] } do |key_id|
  fetch_public_key key_id
end
```

The middleware auto-detects the signature format (draft-cavage or RFC 9421)
and sets `env['http_signature.verified']` on success. Unsigned requests pass
through. Returns 401 by default on verification failure.

### HTTP.rb Signing Client

Automatically sign outgoing requests using the `http` gem:

```ruby
client = HTTPMessageSignatures::HTTPSigner.new(
  key_id:      'https://example.com/users/alice#main-key',
  private_key: private_key
)

response = client.post 'https://remote.example/inbox',
                       headers: { 'Content-Type' => 'application/activity+json' },
                       body:    '{"type":"Follow"}'
```

RFC 9421 mode:

```ruby
client = HTTPMessageSignatures::HTTPSigner.new(
  key_id:      'my-key-id',
  private_key: private_key,
  mode:        :rfc9421,
  algorithm:   'ed25519'
)
```

Supports `get`, `post`, `put`, `patch`, `delete`, and `head`.

### Supported Algorithms

| Algorithm            | Name                | Key Type      |
|----------------------|---------------------|---------------|
| RSA-PSS-SHA512       | `rsa-pss-sha512`    | RSA           |
| RSASSA-PKCS1-v1_5    | `rsa-v1_5-sha256`   | RSA           |
| HMAC-SHA256          | `hmac-sha256`       | Shared secret |
| ECDSA P-256          | `ecdsa-p256-sha256` | EC P-256      |
| ECDSA P-384          | `ecdsa-p384-sha384` | EC P-384      |
| Ed25519              | `ed25519`           | Ed25519       |

## Development

```sh
bundle install
bundle exec rspec
bundle exec rubocop
bundle exec rake
```

## Contributing

Bug reports and pull requests are welcome on GitHub at
https://github.com/xoengineering/http_message_signatures.

## License

The gem is available as open source under the terms of the
[GNU Affero General Public License v3.0](https://www.gnu.org/licenses/agpl-3.0.html).

## References

- [HTTP Signatures (draft-cavage)](https://datatracker.ietf.org/doc/html/draft-cavage-http-signatures)
- [RFC 9421 — HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421.html)
- [RFC 8941 — Structured Field Values for HTTP](https://www.rfc-editor.org/rfc/rfc8941.html)
- [ActivityPub](https://www.w3.org/TR/activitypub)
