# Fastest Log Secret Redactor: Mask PII & Keys

[![make.fun bounty](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/Rapisterr/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f-entry1/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/Rapisterr/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f-entry1/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Entry for the [make.fun bounty](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
"Fastest Log Secret Redactor: Mask PII & Keys".

`main.ts` (Node 22, standard library only) reads the single file in `/input`
and writes the sanitized text to the matching file in `/output`, replacing, in
exact order:

1. API tokens `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` with `[KEY]`
2. Email addresses `/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g` with `[EMAIL]`
3. Card sequences `/\b(?:\d{4}[- ]?){3}\d{4}\b/g` with `[CARD]`

Every other byte is left untouched. The file is processed as latin1 so
non-ASCII UTF-8 bytes round-trip byte-for-byte.

## How it is fast

- **Keys** hop between `k_` anchors with `indexOf` (every key prefix ends in
  `k_`), verify the `sk_`/`pk_`/`mfk_` prefix, and count the token run by
  hand — no regex scan over the whole file.
- **Emails** hop between `@` anchors with `indexOf`, expand over the
  local-part and domain charsets, and take the rightmost dot followed by 2+
  letters: exactly the greedy regex match, without backtracking.
- **Cards** use one native regex replace with the digit groups written out
  (`\d\d\d\d` instead of `\d{4}`), which V8 scans several times faster than
  the counted form.

Measured on a synthetic 1.8 MB mixed log: ~6.3 ms in-process vs ~30 ms for
the plain three-regex-replace reference (~4.8x), with byte-identical output
on the synthetic log and on 80k fuzz cases checked against that reference.

## Run

```sh
node main.ts            # reads /input/<id>.in, writes /output/<id>.out
node main.ts in.txt out.txt
echo 'user=alice@example.com token=sk_live_AbCd1234EfGh card=4532-1111-2222-3333' | node main.ts
# user=[EMAIL] token=[KEY] card=[CARD]
```

## License

MIT
