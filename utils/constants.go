package utils

// RSAPrivateKey is a fixed RSA private key published in this repository.
//
// Deprecated: this key is public knowledge — anyone can read it here and use
// it to sign tokens your service would accept. It exists only for tests and
// must never be used to sign or verify real tokens. Generate your own key pair
// (for example with GenerateRSAKeyPair) and load it from secure storage. It is
// kept only so as not to break the v2 API.
const RSAPrivateKey = `
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAleVSof3Cb+GmY7PgcG7ONLk1+Sa0iHRRpUfADd//Kt0cDErx
AyGr/kLSN1wl5tFiyUEh9AwjRVAo72vNydS0lk14eZAppfEckfSoi2VZxwXfXq+5
H/X8HdmaeVO6rte8Y8dhnHf7b6eK9I7wwnGnCY36woHRCs8OoDRAvIiLwJ+ZSACu
ImioomeTx4I98W5HScpuvae7k+dOkzKy3FRuVmWU2+VMEA4/tGZdGGPiOgAwi/Yj
lsrM59bd+HfQASFLxuyeDG8FrdLSNI7A2VCYYgEb91oF/h+kWxPqMDXvwIhZttz/
aUjPj+V+jsTJl/wK1pdtjw1MruchrRRrhIE57QIDAQABAoIBAGDWZRr4GHw1OExj
MdURELCpEsBii/E3zGNNxjpwgqXLcMpUQ/306+t4edx/8JB8pyhDps7GZKbr0XZT
nAAPJZeQdwt54h4tdXqpp5VepbBZD+RY++00+mrCYPSO7iT0hOWlMl9meA67G59B
FTNZP0OB8QVl3onwGI/REh16zWZj+AQjHJreOjsn/L0IDdXUcEy82wkksRf140p0
3Wdm33H8lIDDEuNJYWCWdoHnUJS1yz75Om+F0pwyCZ1ICQPUAOENohqlJo1iNvrK
JeMlSmr9JM79gMdfb2mwORnyEiWZbTCx1hFLUIbey7tITCW672/cWgcuK/6abOjV
gIX95eECgYEAw/p8lJdGB0sigaavV8HI7qlDubpZIEweG0GBwTKhsLPDF4fRyYVu
88vMfpe8su2jTtX6+RAQk8Up1nH/5XlLa6aEETBZdasm7uHkg9lv/dbR5af2JfNk
wdj5+vg9AtPSXt0PQjNGnC5Z3WJh/xDMF9tuVL/8Dj5pzhxSJ3Sb3+UCgYEAw83E
I53yXfN42mXq7bJNN/gdKXFtJtccWXnf9kAhv4jji9Z55wHCc9hyKWEfOk16qR+p
9Df9PCojquqIcf7p8HhCjz2FXzyV6bz3cnjwIKVYDQ3ym9OoZWaS95qhiSqhAY45
G2nkB7NSTkUuocl62397Y7odgUi7UUKcu8XAgWkCgYEAvz0fdKBpZZScB4hwcmJX
gQ0LWaHOdwXQGyjBRZXy0kuYhM20mcHrk1u8IYxQRwo94iBM194lTw2G1gxIedTz
FAlZtqxHn9t0Eoe8Ri1Ya4vFJyXPvRjVqZPh3FWAs9Gf55Iv4ZnHvYA9kRsAJbZu
cpleALWXcQ7WkJpyUK4prUECgYEAsvWPTipfScVs8Nfz57puXzhTlvxHkhdLnvAI
Za5p6gB4UOf/VMbD7lOmy/ErtIL6GDeLg13lAydUoDNp8B7XvGR+GSNWkhvyvMZs
t2CXwI6+snfMBOZn4/3jV5EqEQ84Rw6xXT/kHbGlCUqr+00GEDYtFZIWw4IxSm0C
iZCNiPkCgYAYjgR1/+lDK66VEZNvvzdauzUHgAKhA0ERmL9qCFPMrNPxWJkqMTut
PqJoottp1D4mcsMdLPuPHFeTiidC3PyEg5R2Ewn6cMNpAHpi7ZXbmxwb6/UpF2E+
awc2rLFX95oAQOJmpqmLiw6klxBoZraqCQueSW6/PdKWiCuifz8iZg==
-----END RSA PRIVATE KEY-----
`

// RSAPublicKey is the public half of RSAPrivateKey.
//
// Deprecated: it pairs with RSAPrivateKey, a publicly known private key, so a
// verifier configured with it accepts tokens signed by anyone. Never use it
// for real tokens; generate your own key pair instead.
const RSAPublicKey = `
-----BEGIN RSA PUBLIC KEY-----
MIIBCgKCAQEAleVSof3Cb+GmY7PgcG7ONLk1+Sa0iHRRpUfADd//Kt0cDErxAyGr
/kLSN1wl5tFiyUEh9AwjRVAo72vNydS0lk14eZAppfEckfSoi2VZxwXfXq+5H/X8
HdmaeVO6rte8Y8dhnHf7b6eK9I7wwnGnCY36woHRCs8OoDRAvIiLwJ+ZSACuImio
omeTx4I98W5HScpuvae7k+dOkzKy3FRuVmWU2+VMEA4/tGZdGGPiOgAwi/YjlsrM
59bd+HfQASFLxuyeDG8FrdLSNI7A2VCYYgEb91oF/h+kWxPqMDXvwIhZttz/aUjP
j+V+jsTJl/wK1pdtjw1MruchrRRrhIE57QIDAQAB
-----END RSA PUBLIC KEY-----
`
