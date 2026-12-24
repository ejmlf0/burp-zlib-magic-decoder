# Zlib Magic Decoder (Burp Suite)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Burp Suite Community 2026.12.4](https://img.shields.io/badge/Burp_Suite-2026.12.4_tested-orange.svg)
![Montoya API](https://img.shields.io/badge/API-Montoya-blue.svg)

English | [한국어](README.ko.md)

> **Authorized use only.** Use this extension only on systems you own or have explicit permission to test. Intercepting or modifying traffic without permission may be illegal, and you are responsible for how you use it.

View, edit and automatically recompress **zlib, gzip and deflate data anywhere inside HTTP bodies**: behind a binary header, or stored as Base64, hex, percent-encoding or a byte array inside JSON, XML and form values.

Some applications compress their own payloads instead of using `Content-Encoding`. Thick clients, mobile apps and enterprise UI frameworks often put a proprietary header with a length field in front of a zlib stream, or place compressed data in a JSON field. Burp shows such bodies as unreadable bytes, and any edit breaks the stream. This extension finds the compressed data, shows it as plaintext, and puts it back exactly the way it was found.

Nothing is hardcoded for a specific product. Candidates are found by signature and accepted only if they actually decompress.

![Compressed request and response shown as plaintext in the Zlib Decoded tab](docs/images/en_decoded_tab.png)

[Install](#install) · [Usage](#usage) · [Try it](#try-it) · [Settings](#settings) · [Troubleshooting](#troubleshooting)

## Features

| Feature | Details |
|---|---|
| Finds data anywhere in the body | Uncompressed data before and after the stream is preserved. Up to 64 compressed items per body, selectable from a list |
| Text-wrapped data | Base64 (standard, URL-safe, with line breaks), hex (`1f8b`, `1f:8b`), percent-encoding (also nested) and byte arrays (`[31,-117,...]`) inside JSON, XML and form values. Rewrapped in the original notation |
| Length fields | When you edit the plaintext, length values in front of the stream are updated to match |
| `Zlib Decoded` tab | View and edit plaintext in any message editor. Edits are recompressed automatically |
| Automatic decoding | In-scope Proxy requests are shown as plaintext in the history and Intercept, and recompressed just before they reach the server. Send them to Repeater or Intruder and work on plaintext |
| Unedited requests stay identical | The original compressed bytes are sent, not a recompressed copy |
| Faithful recompression | Keeps the compression level, window size and gzip header of the original |
| Few false positives | Every candidate is fully decompressed. zlib is checked with Adler-32 and gzip with CRC32. Streams inside PNG and PDF files are left alone |
| Safety limits | Limits on decompressed size, search effort and cache size protect against decompression bombs. On any error the original message is kept |

### How it differs from Decompressor

[Decompressor](https://portswigger.net/bappstore/ef36a66ebeb04412a52ffc17c2f5e15e) is meant for messages whose **entire body** is a gzip, zlib or PKZIP stream, and adds a tab for them. Use it if you need PKZIP, which this extension does not support.

| | Decompressor | Zlib Magic Decoder |
|---|---|---|
| Where the stream may be | Start of the body | Anywhere, including behind a binary header |
| Base64, hex, percent-encoded or byte-array data in JSON, XML and forms | No | Yes |
| Several compressed items in one body | No | Yes |
| Updates length and checksum fields | No | Yes |
| Plaintext in Proxy history, Intercept, Repeater and Intruder without using a tab | No | Yes |
| Raw deflate | No | Yes, where it can be identified (see [Limitations](#limitations)) |
| PKZIP | Yes | No |

Burp's built-in [Decoder](https://portswigger.net/burp/documentation/desktop/tools/decoder) can also decompress a selected value with a recipe. That is a manual step for each message: you decode, edit, reverse the recipe and send the result on. This extension does it in place for every message.

## Install

No Jython or other dependencies are needed. Works in Burp Suite Community and Professional versions that support the Montoya API. Tested with Community 2026.12.4.

1. Download `burp-zlib-magic-decoder-2.1.2.jar` from [Releases](https://github.com/ejmlf0/burp-zlib-magic-decoder/releases), or build it with JDK 17 or later:

   ```
   ./gradlew jar          # Windows: gradlew.bat jar
   ```

   The result is `build/libs/burp-zlib-magic-decoder-2.1.2.jar`.
2. In Burp, go to **Extensions → Installed → Add**, choose extension type `Java` and select the JAR.
3. Add your target to **Target → Scope**. Automatic decoding only handles in-scope requests by default. The `Zlib Decoded` tab works regardless of scope.

The interface is in Korean if the system language is Korean, and in English otherwise.

## Usage

### The Zlib Decoded tab

The tab appears in request and response editors when the body contains compressed data.

- The bar at the top shows the format, position and sizes. If there are several compressed items, pick one from the list. You can edit several of them before sending.
- In Repeater or Intercept, edit the plaintext in the tab. When you switch tabs or send, the data is recompressed and put back in place.
- Binary content and truncated streams are shown read-only, because editing them as text would corrupt bytes. Content larger than 4 MB is also read-only in the tab, so that recompressing it does not freeze Burp.

![Two Base64-wrapped items in one JSON body, selectable from a list](docs/images/en_wrapped_items.png)

- Very large bodies are searched in the background, so Burp stays responsive.

### Automatic decoding of Proxy requests

```
client ──(compressed)──▶ [Proxy handler: plaintext + marker header] ──▶ history / Intercept
                                                                          │
server ◀─(recompressed)─ [HTTP handler: read marker, recompress, remove marker] ◀┘
```

- Images, audio, video and fonts are skipped by `Content-Type` unless they have a `Content-Encoding` header.
- Used only when one compressed item accounts for the whole body, with or without a prefix and suffix. Other bodies, such as JSON with one compressed field, stay as they are and can be edited in the tab.
- The plaintext request carries an `X-Zlib-Decoder` header holding what is needed to rebuild the body. **Keep this header** when you use the request in Repeater or Intruder. It is never sent to the server.
- If the marker is damaged or its cached data is gone, the request is sent as plaintext and a warning is logged. Large prefixes and suffixes are cached in memory, so after restarting Burp, capture such requests again.

![Plaintext edited in Repeater. The server received the new amount](docs/images/en_repeater.png)

### Tool responses

Compressed responses in Repeater, Intruder and Scanner are replaced with plaintext, so Intruder grep and Scanner checks work on readable data. Proxy responses are never changed, because the client expects the original. View them in the tab.

### Length fields

Some protocols store the compressed or original length in front of the stream. When you edit the plaintext, 2, 3 and 4 byte integers (big or little endian) that match the original length are updated.

Up to 8 recent requests per endpoint are compared to rule out values that match by coincidence, so results are best after **two or more requests of different length** have passed through the Proxy. Each update is written to the Output tab:

```
[Zlib Magic Decoder] Length field updated: 301 -> 56 (offset 2, 4-byte big-endian, compressed length)
```

CRC-32 and Adler-32 values in front of the stream are updated too. A 4-byte value (big or little endian) counts as a checksum if it equals that of the original compressed data or of the original plaintext. Checksums that also cover other header fields, and other algorithms, are not detected.

If a wrong field is changed, turn off `Update length fields`. It controls both length and checksum updates.

## Try it

**New to the extension?** The [walkthrough](docs/WALKTHROUGH.md) goes from installation to finding, proving and retesting three vulnerabilities on a practice server.

For a quick check that the extension works, use the test server below.

[`examples/zlib_test_server.py`](examples/zlib_test_server.py) needs only Python 3 and listens on `127.0.0.1`. Its messages are in Korean: `[통과]` means passed.

1. Load the extension, add `http://127.0.0.1:9000` to the scope and turn Intercept off.
2. Run `python examples/zlib_test_server.py`. Add `--proxy PORT` if Burp does not listen on 8080. It sends two compressed requests through Burp and checks what arrives.
3. In **Proxy → HTTP history**, open the edited request. It is plaintext and has an `X-Zlib-Decoder` header.
4. Send it to Repeater, change `amount` and send. The server receives a valid compressed body with your value.

## Settings

**Settings → Extensions → Zlib Magic Decoder**. Changes apply immediately and are kept after a restart.

![Settings panel](docs/images/en_settings.png)

| Setting | Default | Description |
|---|---|---|
| Decode Proxy requests | On | Show Proxy requests as plaintext and recompress them when sent |
| Decode tool responses | On | Show responses in tools other than Proxy as plaintext |
| In-scope items only | On | Limit automatic decoding to the target scope |
| Decode binary content | On | If off, binary content is only shown in the tab |
| Decode partial bodies | Off | Show only the first decompressed item and hide the rest of the body. Requests are restored when sent |
| Find text-wrapped data | On | Base64, hex, percent-encoding and byte arrays |
| Find raw deflate | On | Deflate without a zlib or gzip header |
| Find gzip | On | gzip streams |
| Update length fields | On | Update length and checksum values in front of the stream after an edit |
| Warn on missing marker | On | Warn when plaintext is sent without the marker header |
| Verbose logging | Off | Log every decode and recompression to the Output tab |
| Search range (bytes) | 2048 | How far to look for the start of a stream. Raise it for longer prefixes |
| Inline marker limit (bytes) | 1024 | Larger surrounding data is cached in memory instead of the header. Maximum 16384 |
| Decompression limit (MB) | 64 | Maximum decompressed size. Maximum 1024 |
| Prefix/suffix cache (MB) | 128 | Least recently used entries are dropped, 1,000 entries at most |
| Original data cache (MB) | 64 | Used to send unedited requests byte for byte |

## Troubleshooting

| Symptom | What to check |
|---|---|
| No `Zlib Decoded` tab | The prefix may be longer than `Search range`, or the format is not supported (see [Limitations](#limitations)) |
| No automatic decoding | Is the target in scope? Bodies that are only partly compressed, contain several items or are multipart are not changed, and this is noted once in the Output tab |
| Server error after an edit | Look for `Length field updated` in the Output tab, and make sure the `X-Zlib-Decoder` header was not removed |
| `Invalid marker ... cache miss` | Burp was restarted or the cache entry expired. Capture the request again |
| `Invalid marker ... checksum mismatch` | The header value was changed, for example by an Intruder payload position |
| Requests are processed twice | Another extension with a similar function, or version 1.x of this one, is also loaded |

### Burp Repeater caveats

Two problems were reproduced in Burp Community 2026.12.4 on Windows when sending **more than once from the same Repeater tab**. They also occur with no extensions loaded, so this extension cannot fix them.

- **Compressed bodies are damaged** if the character set is fixed to UTF-8. In **Settings → User interface → Message editor → Character sets**, select **Recognize automatically based on message headers**.
- **Non-Latin plaintext is garbled** from the second send if the first Repeater tab opened after starting Burp was a request with browser headers such as `User-Agent`. Restart Burp and open a short request with only basic headers first.

## Limitations

- Raw deflate has no signature or checksum, so it is found only when it is a whole `Content-Encoding: deflate` body or a whole text-wrapped value.
- Only one layer is decompressed. Compressed data inside compressed data stays as is.
- Brotli, zstd, PKZIP and zlib preset dictionaries are not supported.
- After an edit, the recompressed bytes may differ from what the original client would produce. Any standard inflate implementation can read them.

## Development

```
./gradlew test
```

The tests run without Burp. The last Python (Jython) version is kept in [`legacy/`](legacy) and is no longer developed.

The approach of decoding early in the Proxy and encoding late before sending follows the pattern described by Pentagrid in [Teaching Burp a new HTTP Transport Encoding](https://www.pentagrid.ch/en/blog/teaching_burp_a_new_http_transport_encoding/). The code was written from scratch.

## License

MIT. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
