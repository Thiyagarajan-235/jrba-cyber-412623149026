# Bug Fix Log (`sec_utils.py`)

| # | Function | What goes wrong | Cause in the code | Fix | How I found it |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `parse_syslog_ts` | Crashes with `ValueError` on single-digit days (e.g., `"Nov  8 02:10:03"`). | Used `text.split(" ")` which produces an empty string element on consecutive spaces. | Changed to `text.split()` to collapse consecutive whitespace. | Tested with a single-digit day string and observed the traceback. |
| 2 | `is_private_ip` | Falsely classifies public IPs starting with `10` (like `100.64.0.1`) as private. | Used `ip.startswith("10")` instead of checking the first integer octet. | Changed condition to `a == 10`. | Tested boundary IPs (`100.64.0.1` vs `10.20.0.31`) against RFC 1918 rules. |
| 3 | `defang` | Only replaces the first dot in a domain or IP (`http://a.b.example` -> `hxxp://a[.]b.example`). | Passed count `1` to `.replace(".", "[.]", 1)`. | Removed the `, 1` argument so every dot is replaced. | Ran the starter `test_defang_every_dot` unit test. |
| 4 | `shannon_entropy` | Returns wrong entropy values (e.g., `0.3` instead of `1.0` for `"ab"`). | Used base-10 logarithm (`math.log10`) instead of base-2 (`math.log2`). | Replaced `math.log10(c / n)` with `math.log2(c / n)`. | Verified docstring examples (`"ab"` -> `1.0`, `"abcd"` -> `2.0`). |
| 5 | `roundup` | Rounds to nearest decimal (`4.02` -> `4.0`) instead of CVSS v3.1 ceiling rounding (`4.1`). | Used Python's built-in `round(x, 1)`. | Implemented official CVSS v3.1 integer ceiling math using `math.floor`. | Checked against FIRST.org CVSS v3.1 calculator and docstring examples. |
| 6 | `cvss_severity` | Misclassifies boundary scores (`4.0` as Low, `7.0` as Medium, `9.0` as High). | Used `<=` instead of `<` for upper range boundaries. | Changed comparisons to `score < 4.0`, `score < 7.0`, and `score < 9.0`. | Tested exact boundary values (`3.9`, `4.0`, `6.9`, `7.0`, `8.9`, `9.0`). |
