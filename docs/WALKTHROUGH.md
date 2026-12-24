# Walkthrough: testing an API that hides its data in compression

English | [한국어](WALKTHROUGH.ko.md)

This walkthrough goes from installing the extension to finding, proving and retesting three vulnerabilities. The target is a small practice shop in this repository. It runs on your own computer, and its users and orders are made up. Everything here works in Burp Suite Community.

The shop compresses its data in three different ways, none of which Burp shows as text:

| Request | Body | What you will find |
|---|---|---|
| `/api/order` | `SHOP` header with a length field, then zlib | The server trusts the price sent by the client |
| `/api/receipt` | gzip, without a `Content-Encoding` header | Other users' receipts can be read |
| `/api/profile` | JSON with Base64 of zlib in one field | A user can change their own membership tier |

You need Burp Suite and Python 3. The screens below are from Burp Suite Community 2026.12.4 and version 2.1.1 of the extension.

> The practice server is intentionally vulnerable. It listens on `127.0.0.1` only. On real systems, test only what you have permission to test.

## 1. Set up

1. Download `burp-zlib-magic-decoder-2.1.2.jar` from [Releases](https://github.com/ejmlf0/burp-zlib-magic-decoder/releases).
2. In Burp, open **Extensions → Installed → Add**, choose extension type `Java` and select the JAR. The **Output** tab shows `2.1.2 loaded`.
3. Open **Target → Scope** (or **Settings → Project → Scope**) and add `http://127.0.0.1:9100`. Automatic decoding only handles in-scope requests by default.
4. Turn **Proxy → Intercept** off.
5. Get this repository and start the shop:

   ```
   git clone https://github.com/ejmlf0/burp-zlib-magic-decoder.git
   cd burp-zlib-magic-decoder
   python examples/walkthrough_shop.py
   ```

   Use `python3` if your system has no `python`. Add `--proxy 8081` if Burp listens on another port.

The script plays both sides. It starts the shop, then acts as the shop's app and sends four requests through Burp. Each request is printed as the server understood it:

```
[200] /api/order    in: {"item": "keyboard", "qty": 1, "unitPrice": 89000}
                     out: {"result": "ORDERED", "item": "keyboard", "qty": 1, "charged": 89000}
```

Leave it running. You will compare your own requests with this output.

## 2. See what the app really sends

Open **Proxy → HTTP history** and select the first `/api/order`. This is what the app sent. You can read `SHOP`, but nothing after it:

![The original request is unreadable](images/walkthrough_before.png)

Click the arrow next to **Original request** and choose **Edited request**. For the response, open the **Zlib Decoded** tab:

![The same request and response as plaintext](images/walkthrough_after.png)

- The request is now plain JSON. The extension decoded it as it passed through the Proxy.
- The `X-Zlib-Decoder` header holds what is needed to rebuild the original body, including the `SHOP` header. Leave it in place. It is never sent to the server.
- The response stays compressed in the Proxy because the app expects it that way. The tab decodes it for viewing.

Look at the fields and ask which of them the server should not have to take from the client. Here, `unitPrice` stands out.

## 3. Change the price

1. With **Edited request** showing, right-click the request and choose **Send to Repeater**.
2. In Repeater, change `89000` to `100` and click **Send**.

![A keyboard ordered for 100](images/walkthrough_repeater.png)

`"charged": 100` means the server used the price from the request.

Two things happened when you clicked **Send**. The JSON was compressed again, and the length field in the `SHOP` header was corrected. Without the second step, this server rejects the request. **Extensions → Zlib Magic Decoder → Output** records it:

```
[Zlib Magic Decoder] Length field updated: 58 -> 55 (offset 6, 4-byte big-endian, compressed length, confirmed with other requests)
```

"Confirmed with other requests" is why the script sends two orders of different length. On a real target, let two or more requests of different length pass through the Proxy before you edit one.

## 4. Read other users' receipts

The app asked for receipt `1002`, which belongs to `minsu`, the logged-in user. The numbers look sequential, so try the neighbours.

1. In **HTTP history**, select `/api/receipt`, switch to **Edited request** and choose **Send to Intruder**.
2. Double-click `1002` in the body and click **Add §**.
3. In the **Payloads** panel, add `1001`, `1002`, `1003` and `1004`.
4. Click **Start attack**. The Community edition shows a notice about slower attacks. Click **OK**.

![Receipt 1003 belongs to another user](images/walkthrough_intruder.png)

All four return `200`. Receipt `1003` shows the order and address of `haneul`. Each payload was placed in the plaintext and compressed on the way out, and each response was decoded, so **Grep - Match** and **Grep - Extract** in the Intruder settings also work on the plaintext.

## 5. Change a field you were not offered

`/api/profile` was not decoded automatically. Only one JSON field is compressed, so the extension leaves the request as it is and offers the tab instead.

1. Send the request to Repeater and open the **Zlib Decoded** tab. It contains only `nickname`.
2. The response, however, lists `user`, `nickname` and `tier`. Add `tier` to the request:

   ```json
   {
     "nickname": "minsu", "tier": "VIP"
   }
   ```

3. Click **Send**, then open **Zlib Decoded** in the response.

![The tier changed to VIP](images/walkthrough_tab.png)

The server accepted a field that the app never sends. The `payload` value was compressed and Base64-encoded again for you. The rest of the JSON was not touched.

## 6. Retest the fixed server

Stop the shop with Ctrl+C and start the fixed version:

```
python examples/walkthrough_shop.py --fixed
```

Send the same requests again from the tabs you already have. The server prints:

| Test | Vulnerable | Fixed |
|---|---|---|
| Order with `unitPrice` 100 | `charged: 100` | `charged: 89000` |
| Receipts 1001, 1003 and 1004 | `200` with another user's data | `400`, `no such receipt` |
| Profile with `tier: VIP` | `tier: VIP` | `tier: BASIC` |
| Receipt 1002, your own | `200` | `200` |

The last row matters as much as the others. A fix that also blocks normal use is not finished.

## 7. Write it up

| Finding | Cause | Fix |
|---|---|---|
| Price tampering | The server calculates the total from a client value | Look up the price on the server |
| Reading other users' receipts | No check that the receipt belongs to the user | Compare the owner with the logged-in user. Log repeated misses as a sign of enumeration |
| Changing the membership tier | All received fields are saved | Accept only a list of editable fields |

The fixes are the three lines marked `fix:` in [`examples/walkthrough_shop.py`](../examples/walkthrough_shop.py).

In the report, state that compression is not a protection. It made the traffic harder to read, but it did not check who sent a request or whether a value was changed.

## On a real target

- **No `Zlib Decoded` tab:** the compressed data may start later than the search range, or use a format that is not supported, such as Brotli. The data may also be encrypted, which this extension cannot help with.
- **The server rejects edited requests:** look for `Length field updated` in the Output tab. If the header also has a checksum, look for `Checksum updated` too, and see [Length fields](../README.md#length-fields).
- **A request was sent as plaintext:** the `X-Zlib-Decoder` header was probably removed or changed. Send the request from the Proxy history again.

See [Troubleshooting](../README.md#troubleshooting) and [Limitations](../README.md#limitations) for more.
