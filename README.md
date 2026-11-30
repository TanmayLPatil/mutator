# Mutator v0.1 (Burp Suite Extension)

Right-click a request, fire your own YAML rulebook at one insertion point, and read only the responses that differ from baseline.

## Install
1. Download `mutator-0.1.0.jar` from [Releases](../../releases) (verify with `sha256sum` if desired).
2. In Burp Suite: **Extensions > Installed > Add > Extension type: Java** > select `mutator-0.1.0.jar`.
3. First load creates your local rulebook without overwriting future edits:
   - **Windows:** `%USERPROFILE%\.mutator\`
   - **Linux / macOS:** `~/.mutator/`

   Inside are `config.yaml` and `rules/` (`method.yaml`, `path.yaml`, `value.yaml`). Both are re-read on every click—no extension reload needed.

## Use
1. Add the target to **Target > Scope** (Mutator refuses out-of-scope URLs by default).
<img width="1982" height="926" alt="ssblocked" src="https://github.com/user-attachments/assets/0fce7fbc-47ee-45e0-849a-7f197249e795" />



2. In Repeater or Proxy, right-click > **Extensions > Mutator**:
   - **Method**: runs every `target: method` rule file.
     *(Heads-up: default `method.yaml` includes `PUT`, `PATCH`, `DELETE`, `MOVE`, and `CONNECT`—avoid running it blindly on destructive endpoints.)*
   - **Selection > path / value / ...**: highlight text in the request first (a path segment, parameter value, or header value) and run that file's templates on the selection.
<img width="1974" height="919" alt="ssrightclick" src="https://github.com/user-attachments/assets/1b572133-aacd-4f32-b2c9-3bdad2ca752a" />



3. Open the **Mutator** tab:
   - `BASE` = original request sent `baseline_sends` times (default 3). `same` = matches baseline shape. `DIFF` = investigate. `ERR` = no response.
   - **Bold dark-orange** = a `DIFF` whose response shape appeared only once (`Size = 1`, rarest—look first).
   - Tick **Diffs only**, click a row to inspect request/response, right-click > **Send to Repeater**.
<img width="1966" height="1017" alt="ssmutator" src="https://github.com/user-attachments/assets/351d5219-1caa-4f90-9da7-02dbbbc4d4d0" />


## How "different" is decided
Baseline sends teach Mutator which parts of a response vary naturally. Those parts are masked before hashing:
- Token positions (or dynamic tokens) that changed between baselines (request IDs, timestamps, CSRF tokens)
- UUIDs, long hex strings, long base64-like tokens, ISO timestamps, 9+ digit numbers
- The payload itself when reflected (raw, URL-encoded `+` and `%20`, HTML-escaped, and JSON-escaped)

Shape = `status | content-type | normalized Location | Allow | WWW-Authenticate/Set-Cookie flags | masked-body SHA-1`.

## Rule schema (`schema 1`)
```yaml
target: method | selection
rules:
  - id: unique-name
    note: why it works        # you will forget; write it down
    tags: [403-bypass, authz] # reserved for hit-rate stats in a later version
    action: ...               # see below
