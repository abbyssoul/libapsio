# Serving over TLS

A `tls:` endpoint encrypts connections and lets in only clients that have a certificate. This guide makes the
certificates with OpenSSL 3 and serves files to one user. The program is [examples/tls-9p.cpp](../examples/tls-9p.cpp).

There is no program to mount from such a server yet: it is the next step of the
[plan](proposals/remote-authentication.md#plan).

## Certificates

Run this in a directory that only you can enter. It makes two authorities, one for servers and one for users, so that
nobody can use the certificate of one as that of the other.

```shell
umask 077
for ca in servers users; do
    openssl req -x509 -newkey ed25519 -nodes -days 3650 -subj "/CN=$ca" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout $ca-ca.key -out $ca-ca.crt
done
```

The server's certificate has the names that clients use to connect to it:

```shell
openssl req -x509 -newkey ed25519 -nodes -days 365 -subj "/CN=files" -CA servers-ca.crt -CAkey servers-ca.key \
    -addext "basicConstraints=critical,CA:FALSE" -addext "extendedKeyUsage=serverAuth" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" -keyout server.key -out server.crt
```

A user's certificate has the name of the account as an email address in the domain that the server is told. It must be
the only address. The common name does not matter.

```shell
user=$(id -un)
openssl req -x509 -newkey ed25519 -nodes -days 30 -subj "/CN=$user" -CA users-ca.crt -CAkey users-ca.key \
    -addext "basicConstraints=critical,CA:FALSE" -addext "extendedKeyUsage=clientAuth" \
    -addext "subjectAltName=email:$user@example.org" -keyout user.key -out user.crt
```

Keep the keys of the authorities away from the server: it needs `server.crt`, `server.key` and `users-ca.crt`. Whoever
has `users-ca.key` can attach as any user but root.

## Serve

```shell
make examples
build/Release/bin/tls-9p tls:127.0.0.1:5640 <directory of the certificates> example.org
```

On Linux, name a directory as the last argument to serve the files in it as `/files`:

```shell
build/Release/bin/tls-9p tls:127.0.0.1:5640 <directory of the certificates> example.org <directory to serve>
```

Clients attach with the `aname` `/files`. Only the user who runs the server can use these files, so run it as that user.

To check the connection from the directory of the certificates:

```shell
openssl s_client -connect 127.0.0.1:5640 -CAfile servers-ca.crt -verify_return_error -cert user.crt -key user.key -brief
```

It prints `Verification: OK` and waits for 9P. TLS 1.3 tells a client only after its own handshake if the server refuses
its certificate, so look at the server's log too.

## Users without an authority

`TlsConfig::pinnedKeysFile` lists keys and their users, like `authorized_keys` of SSH. A listed key is accepted whoever
signed its certificate, and also after that has expired. Each line has the digest of a key and the name of an account:

```shell
echo "$(openssl x509 -in user.crt -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1) $user" >> keys
```

## Revoking access

- **Listed keys:** remove the line.
- **Certificates:** set `TlsConfig::revocationListFile` to the lists of revoked certificates of *every* authority,
  intermediate ones included. A list expires. Then all certificates of that authority are refused, so renew it in time.

Then call `ConnectionListener::reloadCredentials`, which the example does on `SIGHUP`. It ends the sessions of users who
would no longer be accepted. If a file can not be read, nothing changes and the call fails. Sessions are not ended when
a certificate expires, only at the next reload.
