/* The certificate reader (components/tls13/x509.c): any bytes as a server's
 * certificate, and as an ECDSA signature. */
#include <string.h>
#include "fz_common.h"
#include "tls13_x509.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    x509_cert_t cert, ca;
    if (x509_parse(data, size, &cert) == 0) {
        size_t ca_len;
        const uint8_t *ca_der = fz_ca(&ca_len);
        if (x509_parse(ca_der, ca_len, &ca) == 0) (void)x509_signed_by(&cert, &ca);
        (void)x509_signed_by(&cert, &cert);
        (void)x509_has_dns_name(&cert, FZ_SERVER_NAME);
        (void)x509_has_dns_name(&cert, "");
        if (fz_verbose()) printf("certificate parsed: CN \"%s\", CA %d\n", cert.cn, cert.is_ca);
    } else if (fz_verbose()) {
        printf("certificate refused\n");
    }
    uint8_t r[32], s[32];
    (void)x509_ecdsa_sig_decode(data, size, r, s);
    return 0;
}
