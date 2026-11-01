# Certificate Signing Request (CSR)

A Certificate Signing Request (CSR) is a block of encoded text that is given to a Certificate Authority (CA) when applying for an SSL Certificate. It contains information that will be included in the certificate, such as the organization name, common name (domain name), locality, and country. The CSR also contains the public key that will be included in the certificate. The corresponding private key is kept secret and is used to sign the CSR.

When generating a CSR, it is important to provide accurate information, as this information will be verified by the CA before the certificate is issued. The CSR is typically generated on the server where the certificate will be installed, ensuring that the private key never leaves the server.

## Generate a CSR using an existing private key using OpenSSL

```bash
openssl req -new -key your_private_key.key -out your_csr.csr
```

Replace `your_private_key.key` with the path to your existing private key and `your_csr.csr` with the desired output file for the CSR. You will be prompted to enter information such as the organization name, common name (domain name), locality, and country.

## Generate a CSR with SANs (Subject Alternative Names) using an existing private key using OpenSSL

To generate a CSR with SANs using an existing private key, you need to create a configuration file that includes the SANs. Here is an example configuration file (`san.cnf`):

```ini
[req]
distinguished_name = req_distinguished_name
req_extensions = req_ext

[req_distinguished_name]
countryName = Country Name (2 letter code)
countryName_default = US
stateOrProvinceName = State or Province Name (full name)
stateOrProvinceName_default = California
localityName = Locality Name (eg, city)
localityName_default = San Francisco
organizationName = Organization Name (eg, company)
organizationName_default = My Company
commonName = Common Name (e.g. server FQDN or YOUR name)
commonName_default = example.com

[req_ext]
subjectAltName = @alt_names

[alt_names]
DNS.1 = example.com
DNS.2 = www.example.com
DNS.3 = api.example.com
IP.1 = 192.168.1.1
IP.2 = 10.0.0.1
```

Then generate the CSR using the following command:

```bash
openssl req -new -key your_private_key.key -out your_csr.csr -config san.cnf
```