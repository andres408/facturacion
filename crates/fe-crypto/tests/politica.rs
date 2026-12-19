//! Política de certificados (Regla-2, pág. 648), selección de CRL,
//! ubicación de la firma (§10.8) y firmadores cuya llave no corresponde al
//! certificado (`--features pruebas`).
//!
//! Certificados **fijos** (solo la parte pública; las llaves se descartaron
//! al generarlos con OpenSSL 3.5 en un contenedor efímero, válidos hasta
//! 2051): ni aws-lc-rs ni rcgen pueden firmar con SHA-1 ni generar RSA-1024,
//! así que no se pueden armar en tiempo de prueba.
//! - `RAIZ2048`: raíz RSA-2048, sha256WithRSA.
//! - `HOJA_SHA1`: hoja RSA-2048 firmada por `RAIZ2048` con **sha1WithRSA**.
//! - `HOJA_RSA1024`: hoja de **RSA-1024** firmada por `RAIZ2048` (sha256).
//! - `RAIZ1024`: raíz de **RSA-1024** (sha256).
//! - `HOJA_DE_RAIZ1024`: hoja RSA-2048 firmada por `RAIZ1024` (sha256).
//! - `RAIZ_SHA1`: raíz RSA-2048 **autofirmada con sha1WithRSA** (como
//!   algunas raíces antiguas).
//! - `HOJA_DE_RAIZ_SHA1`: hoja firmada por `RAIZ_SHA1` con sha256.
//! - `SUB_SHA1`: subordinada firmada por `RAIZ_SHA1` con **sha1**, y
//!   `HOJA_DE_SUB_SHA1` (sha256) debajo.
//! - `SUB_SHA256`: subordinada firmada por `RAIZ_SHA1` con sha256, y
//!   `HOJA_DE_SUB_SHA256` (sha256) debajo.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use fe_crypto::pruebas::PkiPruebas;
use fe_crypto::wss::{OpcionesSobre, VIGENCIA_TIMESTAMP, firmar_sobre};
use fe_crypto::{
    AlgoritmoFirma, AnclaConfianza, CadenaCertificados, Certificado, ErrorCertificado, ErrorFirma,
    ErrorFirmador, OpcionesFirma, OpcionesVerificacion, Signer, firmar_enveloped,
    verificar_firma_con,
};
use time::macros::{date, datetime};
use time::{Duration, OffsetDateTime};
use x509_parser::prelude::{FromDer, X509Certificate};

const RAIZ2048: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIDaTCCAlGgAwIBAgIUGUBEuoxfTS2d1Yo13xaVKNopT1QwDQYJKoZIhvcNAQEL\n\
BQAwOzELMAkGA1UEBhMCQ08xGTAXBgNVBAoMEEZFIFBSVUVCQVMgRklKQVMxETAP\n\
BgNVBAMMCHJhaXoyMDQ4MCAXDTI2MTIxOTE5MTQxN1oYDzIwNTEwODEwMTkxNDE3\n\
WjA7MQswCQYDVQQGEwJDTzEZMBcGA1UECgwQRkUgUFJVRUJBUyBGSUpBUzERMA8G\n\
A1UEAwwIcmFpejIwNDgwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCH\n\
1hiORN76Z0e1Mtf4U6ReaO5M9A/6Ge/zuXyO5oWpD1IJFPksAXj2YF3bviQArz2d\n\
WBMC4v2HpfYWLWk/LfBTvZhdUZcqg0MR+ma7hDV/neYdicFoMjeTZGQ+G3bzRKKe\n\
fk4DC6UCDRtvLhYs1xOy5AM6IW/6PFO6zDm2EACx2l+iYQRk6JUQiJDLtFzeVG/M\n\
P2Qylb+ClqnVfQyzTxEJb3kBztSm9eho7g37FtJLTzBXt9LO5HOoCjJz9Qqdr8/S\n\
9KFkYvZJV0HHuZz8HBj7TIDuzWGJLMAP4hIE5T+w0m2vioBjxuD/EBMieuvrt1dO\n\
mMhrblUabbdwB5k8B2OnAgMBAAGjYzBhMB0GA1UdDgQWBBQEJBFxl9ZyEkGpZhk5\n\
Cnw2k1r55TAfBgNVHSMEGDAWgBQEJBFxl9ZyEkGpZhk5Cnw2k1r55TAPBgNVHRMB\n\
Af8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjANBgkqhkiG9w0BAQsFAAOCAQEAYgWt\n\
wEg+7LV5mgMR9OuZVqzjb38NG/7IRgGzvp+oQH30cDQQ/EgeCCgVeo8l+hr4GMHE\n\
zohiVxYMPmHwNi1mgFgflmXI9zzmRLE7vFBeT/R/hIRwG/tfjN81ybQ2HBbc5+5S\n\
XvRPODwU/GSXGnW8w5b9cKpGlsD6p+iIXjERkiYQ4TJ/ht4iLVicXpeXXERH35mD\n\
E+pIbVDHYpVJHpcNHRJQ57EXd1ztwp/FLFBrty1XpqdeCrPWEbanwyrX2IHEj/A3\n\
Ub7DorKSripDKHgtqyigunXNzxkREvb/P8VBevI7vrGOV51GKyL7yLtwwcbbCrxx\n\
R+immcJxq4Z9786CSA==\n\
-----END CERTIFICATE-----\n";

const RAIZ1024: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIICZDCCAc2gAwIBAgIUBBWY420ZQC8m1e8TBZPHn3xzap8wDQYJKoZIhvcNAQEL\n\
BQAwOzELMAkGA1UEBhMCQ08xGTAXBgNVBAoMEEZFIFBSVUVCQVMgRklKQVMxETAP\n\
BgNVBAMMCHJhaXoxMDI0MCAXDTI2MTIxOTE5MTQxN1oYDzIwNTEwODEwMTkxNDE3\n\
WjA7MQswCQYDVQQGEwJDTzEZMBcGA1UECgwQRkUgUFJVRUJBUyBGSUpBUzERMA8G\n\
A1UEAwwIcmFpejEwMjQwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBAMc/EAu4\n\
2AlhiaLz95RD1c2boPtW4oiPA0UN6Psnln8lQf57VUJ5TNxZeWijuqatrU6LGPHD\n\
W7L18UYWxZdvLwbARobnjxkDLfcEHP9yrwxTuxVhV/rEX+zaAIJqEcDU1UI+GtyE\n\
v5jQxUGy0GlygIDybfe4yHSPV+HrCS87bM8HAgMBAAGjYzBhMB0GA1UdDgQWBBSE\n\
ZzTSrQN488Qoq6+jrQmqP1o5sTAfBgNVHSMEGDAWgBSEZzTSrQN488Qoq6+jrQmq\n\
P1o5sTAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjANBgkqhkiG9w0B\n\
AQsFAAOBgQAW8mmQJasmPHZMQEu+zkmnupRZLCXcucgOa7K0AevjDckaLLIQRSpe\n\
80ua+RUx5+cFtjpUL6FsfE3aY+B0qkO+dd2lxFNEzmtQgEM3vfj7d8kXsf4W54bQ\n\
sp0EV8oiWkUyxnxKtB7TdIIEEUf9eXAaiY66gGSSN+LHIPiN4h0kZQ==\n\
-----END CERTIFICATE-----\n";

const HOJA_SHA1: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIDXDCCAkSgAwIBAgIJAIxYHtKy0FwEMA0GCSqGSIb3DQEBBQUAMDsxCzAJBgNV\n\
BAYTAkNPMRkwFwYDVQQKDBBGRSBQUlVFQkFTIEZJSkFTMREwDwYDVQQDDAhyYWl6\n\
MjA0ODAgFw0yNjEyMTkxOTE0MTdaGA8yMDUxMDgxMDE5MTQxN1owPDELMAkGA1UE\n\
BhMCQ08xGTAXBgNVBAoMEEZFIFBSVUVCQVMgRklKQVMxEjAQBgNVBAMMCWhvamFf\n\
c2hhMTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAPIEv86PpjaYnMRj\n\
fPId0hF6r0/mo/eabMK36160dWrjgMyi1VFy1IsH6mwQeBEdujW8bgVMx6rkHbUX\n\
zZphStxeJsB3xFvPclSH8ENpJcRkBcO6V3FWRJ28+grFXD7g3O8dyoi8uNjsDosz\n\
u/1Z7S0j1uK8FFkWMoEPmYFsNrKtldtbDIk+qJM9s+y4ssU0te5+6hMSG9DDFzMi\n\
60KR5oHjCJMoDhekJWhhK4Gp3Gn9nGNWS2K5xMmU2DIEFtrCg7xfwwO2cJQQlQFu\n\
W2dLBmQxJHfZl0QP2ZtbTGhYOwjopGe5T5aGb/389quRAKh7lUKZTjllnajhwdjB\n\
agLjz0cCAwEAAaNgMF4wDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCBsAwHwYD\n\
VR0jBBgwFoAUBCQRcZfWchJBqWYZOQp8NpNa+eUwHQYDVR0OBBYEFHgMD4tpagNM\n\
UQEH1bdTGMF3nFYAMA0GCSqGSIb3DQEBBQUAA4IBAQBvZf67euTrSew/QQknheWb\n\
ozCsHtZuQ9aqMd9dAYbwXNHzN2JGGwzjknn/BVXxMhZ8GSyhtr3TRdLfpLToevem\n\
aMOnPOkUt/79fMW14Srnv4gUjFjKG9Xc6hg8dfrNAnTm7Tr+xokspTmPUQGlJmI8\n\
3wE0mbhhOgtp6ywot0X+m1pp6jYwZxdX3jELKOunaLLzxc/tc0Xe/EnfwOsPbjTZ\n\
Z7CMALxo3eKl10Z+MkLQ5OFk/OMU5aS9IBCa1bnGW+ob4DdT8Nf3ua0Z8B/s+Yx+\n\
HV0UygnMFdxaFx4Nm2Epmv4GClLdoOsbqWjSvPq+33jglAmfE8WDD5wGKLV9Z1j3\n\
-----END CERTIFICATE-----\n";

const HOJA_DE_RAIZ1024: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIC4jCCAkugAwIBAgIJAPoh6ZClPspdMA0GCSqGSIb3DQEBCwUAMDsxCzAJBgNV\n\
BAYTAkNPMRkwFwYDVQQKDBBGRSBQUlVFQkFTIEZJSkFTMREwDwYDVQQDDAhyYWl6\n\
MTAyNDAgFw0yNjEyMTkxOTE0MTdaGA8yMDUxMDgxMDE5MTQxN1owQzELMAkGA1UE\n\
BhMCQ08xGTAXBgNVBAoMEEZFIFBSVUVCQVMgRklKQVMxGTAXBgNVBAMMEGhvamFf\n\
ZGVfcmFpejEwMjQwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCZ3cLB\n\
EgvbK9JtJZE/T/vvTG/DFenEkWF273o5Nfk0GTNYQQ0feyVBX7c5Pc/qXFl3+QXO\n\
PH1DfVuHga15V7LKgXsTXf6BCf4XlO+QLa6mvgKx7pQUKl45VetYlxLmzG2HrYr/\n\
kvpc6FDNc1TZLswzQp4AsV46/5iQgFY86r1dDCHTpp14biDTWixpRaTMcEri53RP\n\
eqRWRGHuKXr58wJ8KbP7/gS2LNbskWtVc/u41K/xAYZOrsbJU57q4tQ/bpEs1yMs\n\
xauUKJfYWgjFG9omQe5hUnF+bW3xOIuX7n3xSS9kveF47jnLc7hlsThJu4pvsBjX\n\
0YXOmCcAn37M+HRDAgMBAAGjYDBeMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQD\n\
AgbAMB8GA1UdIwQYMBaAFIRnNNKtA3jzxCirr6OtCao/WjmxMB0GA1UdDgQWBBRC\n\
ynXe5HlcNTbr2TJ6jta7pUgytTANBgkqhkiG9w0BAQsFAAOBgQCXzGDstPNEArh2\n\
kAMsU3YNiVH4JfnuZlZyyiA42DswgQkNDBnkywQIq/tgqWT51hWP5Kkd8eB5sG/Z\n\
F6UcwqFP/7Q3nH+9YYeCqxCzxoFmd3bIwjqXGaRYlavbogdgJ17OSecZEaC2xF6B\n\
RqrYKFIGvTkkzeZyuyao7o96LiTFLA==\n\
-----END CERTIFICATE-----\n";

const HOJA_RSA1024: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIC2zCCAcOgAwIBAgIJANjQE7HN1JnDMA0GCSqGSIb3DQEBCwUAMDsxCzAJBgNV\n\
BAYTAkNPMRkwFwYDVQQKDBBGRSBQUlVFQkFTIEZJSkFTMREwDwYDVQQDDAhyYWl6\n\
MjA0ODAgFw0yNjEyMTkxOTE0MTdaGA8yMDUxMDgxMDE5MTQxN1owPzELMAkGA1UE\n\
BhMCQ08xGTAXBgNVBAoMEEZFIFBSVUVCQVMgRklKQVMxFTATBgNVBAMMDGhvamFf\n\
cnNhMTAyNDCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEAwbQxI04iTfXts/9X\n\
cEsbbRq3xshQedLpaEpgLafmZ9MmMVe6TEwoRNZAlIXxbvjiRRBKWK7ssvAzEoJQ\n\
8ok5Zpgwk0lxtEMxZh2ydGc4U7RcyeMfdUJfrniev0is2viYho6WcaTt9379YaGO\n\
JcxP8sDb7JUqrsNmqQes1UhD3bUCAwEAAaNgMF4wDAYDVR0TAQH/BAIwADAOBgNV\n\
HQ8BAf8EBAMCBsAwHwYDVR0jBBgwFoAUBCQRcZfWchJBqWYZOQp8NpNa+eUwHQYD\n\
VR0OBBYEFJ83ZNW3V9CB1ACyKh2W52WFd/ARMA0GCSqGSIb3DQEBCwUAA4IBAQBy\n\
/c3/bCOK6UQDtNiv7ybxyKBuNOHfxy7UPRGHwpGAf9LwIrZRO4yP2z8wdXAeyaZI\n\
2q79VinPexz9YULL9ob3KtFFWsVGahqFfSHBvAGKflD0SXB9473XJ6vIqJgJrGvp\n\
5vtViT8Pbg5MgIYH+ZUdvXxCE+ZqpMpYHz7LDw0+gwvGYKAIdx87OnDcc5zWszni\n\
yECCjy1Bv5DSWXFIQjUgKHdkCo5eTSTRUDMRwURsaIfAmRJ38CVzP1aOrGdrHuYm\n\
rAhc11J6x/sSPbXJWhQI+nuuEGyQzW2h+p/qQOwnO8/MM+7tnWdRF2Z44OuN+IL8\n\
4Lfn2sPAPrAVBtI/w/lP\n\
-----END CERTIFICATE-----\n";

const RAIZ_SHA1: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIDazCCAlOgAwIBAgIUba6PGgz2NP2YyeS83KCVT70PYcwwDQYJKoZIhvcNAQEF\n\
BQAwPDELMAkGA1UEBhMCQ08xGTAXBgNVBAoMEEZFIFBSVUVCQVMgRklKQVMxEjAQ\n\
BgNVBAMMCXJhaXpfc2hhMTAgFw0yNjEyMTkxOTMyMjhaGA8yMDUxMDgxMDE5MzIy\n\
OFowPDELMAkGA1UEBhMCQ08xGTAXBgNVBAoMEEZFIFBSVUVCQVMgRklKQVMxEjAQ\n\
BgNVBAMMCXJhaXpfc2hhMTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB\n\
AL5lmyJvju/fVzjS6yDtimFVUnrcCOQistkWDVZpEP15KgcuUhoQqkcjKnVsf1MS\n\
AvummxumdywWQZ8qHZ0+cmrsTn3hmSPNmUUV4ma64mejoFzYl/w1A0ng02hee/JW\n\
XGsrXcxltYLUWWegjtULgeNaMx0U6Ag8zRBliZDeyl4hA6gavuTZ4XjZTSo7Rgn4\n\
asChR7eNV/2X1HFstPKLQ0z6k+9A8G0kUYQGzfTbtvU1Yg6reoEDOcNGc2jSPdjD\n\
tU94snJnGWYQ7smd5Lv9/gV6WOmasnO23D4Y2q+xZGaqolMyLLAPsBONpZj4KNaE\n\
JZO7owq/upkjB8jzWPRrS5UCAwEAAaNjMGEwHQYDVR0OBBYEFEVo7R2JBLlmYe4v\n\
g0rrmfj8lq6CMB8GA1UdIwQYMBaAFEVo7R2JBLlmYe4vg0rrmfj8lq6CMA8GA1Ud\n\
EwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMA0GCSqGSIb3DQEBBQUAA4IBAQBP\n\
qytfSiM/8FPlY4JTiIEA7Xy2QIr8CT8LDi6K2O+hSLR7SGXCcfcWCKvVM4QHTiFg\n\
XbrDD2orbftBRJ6SAuSwbebkIXBy2TQNz3Or9ecKrPLg+/mqN1uCR562QIWY8xcq\n\
9hcLFoK8KeMEooVvTWcimtQAuYdfhvAPFByx+deSugEXrZ0rQ9zPWJeUO9oqD5vW\n\
Ia7IbeY/5mvgtklM5CVUE4uYr7Mi++580VQ3+GinFSkL+v208OaW6gwBmJQIRg5+\n\
wHAPGMX9S0CGPv0foI2Cy+0Ax/5a+iJuEsWbwPc943UJEpQbnnQ65cWF2nRR/J2r\n\
PFf1AHGbV3HNBTJ4A2v1\n\
-----END CERTIFICATE-----\n";

const HOJA_DE_RAIZ_SHA1: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIDZDCCAkygAwIBAgIICkalQx86OPgwDQYJKoZIhvcNAQELBQAwPDELMAkGA1UE\n\
BhMCQ08xGTAXBgNVBAoMEEZFIFBSVUVCQVMgRklKQVMxEjAQBgNVBAMMCXJhaXpf\n\
c2hhMTAgFw0yNjEyMTkxOTMyMjhaGA8yMDUxMDgxMDE5MzIyOFowRDELMAkGA1UE\n\
BhMCQ08xGTAXBgNVBAoMEEZFIFBSVUVCQVMgRklKQVMxGjAYBgNVBAMMEWhvamFf\n\
ZGVfcmFpel9zaGExMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtJ3r\n\
rjHIUXP2l7W+eSljEKvJc9zVCVHEHqV20dAim+hOQLJoWMFDilzPFP8hB/OcgLAQ\n\
epZNvnnTCWzrVaANIJQJu2PW4uXsvH5IyFBenJ3JN5iWVFI/e7CLQqafbN8yp5lF\n\
1ybMKRtGFdJaFV647Wr6j+VaqSNggJfTeU0HnMG0TVJnqXG2Kvc4mHy91Y8OyHuz\n\
o/S6FgJReOKnh1L1pXSQorPWMBVa+xF6GC5lszZNMyYRg72Pi33Sx1+0BqckYb7h\n\
Js42bJzxVgogOK1bMLZzB8N/16Fz0wiQxLEQ5bEKIz3I/AJn8DCag9430w+DIL/I\n\
ddsjKeslpIRzh/2ZAQIDAQABo2AwXjAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQE\n\
AwIGwDAfBgNVHSMEGDAWgBRFaO0diQS5ZmHuL4NK65n4/JaugjAdBgNVHQ4EFgQU\n\
J6/uNEelSHM0nMiNAdoglY4TBBkwDQYJKoZIhvcNAQELBQADggEBALS3DjU8GwSu\n\
80rargUTO55NkuSv4eRgyJiBF42eQ+ofUSvnKQT6PRh8oa7qPpNxn6qJHN5jqY2x\n\
ps1wriJ+bX/W7OzE5rkOLxfpm1PKUuI/esVx9VjvjEqEytfPwoMbpPTRJ3cR6R/j\n\
Jr6iRiJLs4gH4yAY3vzu/IYk0jbg/QBpoxrZ+UFlx52SPcuCEa9pckVGlOZeclFJ\n\
xfdPsStK84GQL0YtPt0/KwZlSKEEJWxB7VQH7YSenhttYyXm8XEbRjCJVsS436Mr\n\
tDyVQCn70XgrFER4tH3dk3x/RciJljA9xm+Qwsju5pkuR7AX5Qg2EY39+29Lh7xR\n\
K6wS/a8BUn0=\n\
-----END CERTIFICATE-----\n";

const SUB_SHA1: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIDYjCCAkqgAwIBAgIJAJz0hT65pZqdMA0GCSqGSIb3DQEBBQUAMDwxCzAJBgNV\n\
BAYTAkNPMRkwFwYDVQQKDBBGRSBQUlVFQkFTIEZJSkFTMRIwEAYDVQQDDAlyYWl6\n\
X3NoYTEwIBcNMjYxMjE5MTkzMjI4WhgPMjA1MTA4MTAxOTMyMjhaMDsxCzAJBgNV\n\
BAYTAkNPMRkwFwYDVQQKDBBGRSBQUlVFQkFTIEZJSkFTMREwDwYDVQQDDAhzdWJf\n\
c2hhMTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJ9hzwokn9srtywW\n\
hqTzFrj53gpXsXEUrBghwbHfHQDwDbqPtrf9rICLGGDJmBVLqrUIjMbKav79JVEU\n\
ln8rV7R51/iDRYjwi4VAX8YEl1+0QHnLSZ9lsIptBFFauCKA0QFUNHGWuTkCSLed\n\
O3a/4EIJuzilIZXoPyY/9RBY3O+DfVstoVPa/UEDcRDMEdq9xE9PyYrSxQ4NuKxf\n\
jNXvGHf1iXxUaVHYoKZ+68s2oSSxwqTrlkr+WJA/0ed9YsVPg83tP4BH1lrNSpgd\n\
QiJ0U+oXV9zQ1zlKc6Lnc3qgGp0iP7g9tAqhli78CHuu5x2wWncmxaHq8BBm9Wdc\n\
bd5Ptg0CAwEAAaNmMGQwEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMC\n\
AQYwHQYDVR0OBBYEFDG2mlwGaOz/G3VR7NgMegTQF0gWMB8GA1UdIwQYMBaAFEVo\n\
7R2JBLlmYe4vg0rrmfj8lq6CMA0GCSqGSIb3DQEBBQUAA4IBAQAr1TT8cOT7/mpR\n\
PXJlgNoixfweYJSSx+T2acwCpemUIXGjmU/W1/T4Td35vJGNLc4RLYUl+2KnusF4\n\
oWg49yP/QQT8jfG7Yw8VrSaFE9DL2b99mgfGZhxZDRoHRzRLX4UJYE08h3kWJiuu\n\
RbkJziysoqHWxsv7WThoa2SP9E7GUr+zu7epx/heNMjSV+thx34xqhmoGOsaUJeu\n\
eXXSZfATLWRocMfVT/wFLbmMC/ayWWPdfLA4nUDJ1AANF7PvYzjetIdeZd/wW4xB\n\
4SMBtBf1MTNF5LFhp0cV12tfqG8fmlN7V/nWswc4AdvNxHu7RRKrURJh9JHXMnAs\n\
3lFAZHA2\n\
-----END CERTIFICATE-----\n";

const HOJA_DE_SUB_SHA1: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIDYjCCAkqgAwIBAgIIXB5sUAjJV/gwDQYJKoZIhvcNAQELBQAwOzELMAkGA1UE\n\
BhMCQ08xGTAXBgNVBAoMEEZFIFBSVUVCQVMgRklKQVMxETAPBgNVBAMMCHN1Yl9z\n\
aGExMCAXDTI2MTIxOTE5MzIyOFoYDzIwNTEwODEwMTkzMjI4WjBDMQswCQYDVQQG\n\
EwJDTzEZMBcGA1UECgwQRkUgUFJVRUJBUyBGSUpBUzEZMBcGA1UEAwwQaG9qYV9k\n\
ZV9zdWJfc2hhMTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJ1jwxzb\n\
q6o5jmeHRTp7JwoY81iP8NOJeZOoMRIgdRlcZDbpRkjnu44Ly+i4VdcRvkb642eX\n\
pVnaicFq4WuTRWxPdNqrYNAy8ukZzZJk40I9pOVlDYKwqLZBro1i4J7CB0+UjVKc\n\
7CD4dV73BDWTYnK5W11CAuSNRnOAPbV1/A8UU/zsROVUSfdJVCferEkzcPDkeNk5\n\
nr3Kqjy1h/JmwXOkyygrqsUf1sucdrKsUmgQWlZeFsOU7A/7ULNAiW6E9ane5oC6\n\
BK0HspxXLoTVz9OqGB6PXmeB1CNGM/0xj8Vp6eXPsGeiLBN+SExdi6xyQDQlaiVD\n\
fr8PEYPL6g540K0CAwEAAaNgMF4wDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMC\n\
BsAwHwYDVR0jBBgwFoAUMbaaXAZo7P8bdVHs2Ax6BNAXSBYwHQYDVR0OBBYEFFbM\n\
tCQ16k2oBbGNxRqd+Wxugj8tMA0GCSqGSIb3DQEBCwUAA4IBAQBoBuBSkJDB9lmL\n\
J66ZVUTSjzh31sFjV0gdhWiwBk8ycIZ8f8qrvEXSBQ3rUGr9aXHajegklXXGaUHL\n\
aTf+a3BJ4O+rQnEL3NaDFGw1z/yfNwDEYTNw6KBFbSbUY9c95lJISVDvEsc+hx9Z\n\
gLWXMcjN9qHhO4VmQToc0UDVTC0uaYLV0F+bu4lJp5nGGSnZgj9w1RnZGKFYI+NK\n\
YslKTA1Is/km2ovF2DciSjsWJZgGufq1Pxg0fojC9dW0vp8tdybNhj5vWKAmDz26\n\
wHt3uEbufmjdNTsZInjhpskweyXp+kQ3K6oSDPH0yKgmDwNXQEsk9htuTpTurY2G\n\
pfd71EG9\n\
-----END CERTIFICATE-----\n";

const SUB_SHA256: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIDYzCCAkugAwIBAgIIDB7GYse9uD0wDQYJKoZIhvcNAQELBQAwPDELMAkGA1UE\n\
BhMCQ08xGTAXBgNVBAoMEEZFIFBSVUVCQVMgRklKQVMxEjAQBgNVBAMMCXJhaXpf\n\
c2hhMTAgFw0yNjEyMTkxOTMyMjhaGA8yMDUxMDgxMDE5MzIyOFowPTELMAkGA1UE\n\
BhMCQ08xGTAXBgNVBAoMEEZFIFBSVUVCQVMgRklKQVMxEzARBgNVBAMMCnN1Yl9z\n\
aGEyNTYwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCsoACZ8rEe88KL\n\
tkDuLCzKxIhxZyboIeS5+BGOmEK5ZNOQd4N/uQjw3fXDMJYs1G2H3pOlnSUqv5LJ\n\
t004zhBV3v1DxqF1eacl1rYPrFgSoen26GXqCWxnu/3FyHKpMYzdWbz9/XS4WHub\n\
d8PDZPmKkvIYWh8Ngx7MAFLTfjlCYC8V2CUBbk+JcdPmT1axD8e6bL1XKAHKhp3G\n\
MjCoxYtvIAMUFF4QOJRUND2kl1ln8rHbQ0lx61PF8tEuBAVEVTO5XyuD/xwiwP6e\n\
x0Ri+B11okLqJXd9JMoaPiJk6mpiTn3ejdmLjr0Trx7QsYulcp7QUVk/Eg8+iJ7w\n\
fTMSREKzAgMBAAGjZjBkMBIGA1UdEwEB/wQIMAYBAf8CAQAwDgYDVR0PAQH/BAQD\n\
AgEGMB0GA1UdDgQWBBQvmg8pqDkA8zXYFyjGWtN1YHPUwTAfBgNVHSMEGDAWgBRF\n\
aO0diQS5ZmHuL4NK65n4/JaugjANBgkqhkiG9w0BAQsFAAOCAQEAZylMyMZgJ/pf\n\
tJJlJWbQzj6eGF0VCFVClLzqAEHf+xapBFegciTxrbUQ8dEyA+VFy4UqRBEQpQWn\n\
aPzyjaQ6L5EhMQGEPPMgHa6lI1n56W3Xh/3m+12Ei9UsPOR6VtllwhPn/+R8rmRJ\n\
JVUsCg7kebbzcgAYBP0zzPOjepfLcN2REIwMPDpRh+cR/0Fv1lARSFJnPLACIYPB\n\
Lhm0b7Ewkm14phXZQEOloBLV8PEST+WHg4uVicI4ptQwB2Ki4dJSExQbsniXCwic\n\
jV5ikiEqvVeXSdEQdiUjAojQ8kUTcGUFSy3QzP70yhkMJ/wzemrCPuHSJ4VuesaG\n\
tZB9WFlAxQ==\n\
-----END CERTIFICATE-----\n";

const HOJA_DE_SUB_SHA256: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIDZzCCAk+gAwIBAgIJANMqnWFQnz2yMA0GCSqGSIb3DQEBCwUAMD0xCzAJBgNV\n\
BAYTAkNPMRkwFwYDVQQKDBBGRSBQUlVFQkFTIEZJSkFTMRMwEQYDVQQDDApzdWJf\n\
c2hhMjU2MCAXDTI2MTIxOTE5MzIyOFoYDzIwNTEwODEwMTkzMjI4WjBFMQswCQYD\n\
VQQGEwJDTzEZMBcGA1UECgwQRkUgUFJVRUJBUyBGSUpBUzEbMBkGA1UEAwwSaG9q\n\
YV9kZV9zdWJfc2hhMjU2MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n\
oBIN6gZC5K+oBHtVCsrH9JiKnb0GTNZHPc/QqwesGtw76EoqgDwKZU6Gu22xoSLj\n\
0ocJo/giX9gPm2AX4WO8LZSszcKiSr1ZSogNRzqsbF7WCTHsp+9FdYZWydJ19ibP\n\
AKB9lxXezYHZHB5irbkwh2tiQLzvP0yY14/9V1y5XmMMEOwDLs8oN/VOhJ2XsYWW\n\
2BopWaAptUqMmDwZQobRpDKpkpNsSodCvGzMmtkNbY46tGEcaF55U53IHuDRiFGP\n\
aguivOx9S9oJ/+7nlPG3iiZrBJ6D5LtR63mV2DAdR5PGdMCoSCVzg1Uuu38z3l7o\n\
5klYg0yWS4HMGtrBrz4KBQIDAQABo2AwXjAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB\n\
/wQEAwIGwDAfBgNVHSMEGDAWgBQvmg8pqDkA8zXYFyjGWtN1YHPUwTAdBgNVHQ4E\n\
FgQUPEi79YRIrzFBs5HpqYyEax8PbJMwDQYJKoZIhvcNAQELBQADggEBAH0Js0QC\n\
+4S2LCyax57OCAE27ABaDOzeb4Tj0HfmELPlSMIOWLOUEjugTNPFhyIdN0wB52dq\n\
uvfkpZnEplYpbDwemkLD9vrZLBrAT4G2JjLSpMZhMOA2L/r2lO71bcf6SuUFlUoM\n\
Iu0U6Akezam5rzHn9vuN5RG0teWZ1dL2gzdiyqvpibmQswujrn68is1zBmIQE9S4\n\
hmJ92115N4y5b5gCnkxruQpKzitFlk3QFsd9H4fjveYpukREaXneNE+MUxUYWIsG\n\
mOGB7SMwJDS6oiOJEIEe1HCYCgRpMlNthx9T54bT2V5K+h5JQYmx6GP9kPjw806Z\n\
0/Dl/oUh1weBUGg=\n\
-----END CERTIFICATE-----\n";

fn cert(pem: &str) -> Certificado {
    Certificado::desde_pem(pem).unwrap().remove(0)
}

fn ahora() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

#[test]
fn los_certificados_fijos_son_genuinos() {
    // Control: sin la política, x509-parser acepta la hoja SHA-1 (es lo que
    // reprodujo el revisor), así que el rechazo de abajo es por la política.
    let raiz = cert(RAIZ2048);
    let hoja = cert(HOJA_SHA1);
    let (_, r) = X509Certificate::from_der(raiz.der()).unwrap();
    let (_, h) = X509Certificate::from_der(hoja.der()).unwrap();
    assert_eq!(
        h.signature_algorithm.algorithm.to_id_string(),
        "1.2.840.113549.1.1.5"
    );
    assert!(h.verify_signature(Some(r.public_key())).is_ok());
}

#[test]
fn rechaza_sha1_y_rsa_1024() {
    let ancla =
        AnclaConfianza::sin_crl_solo_desarrollo(vec![cert(RAIZ2048), cert(RAIZ1024)], vec![]);
    assert_eq!(
        ancla.validar(&cert(HOJA_SHA1), &[], ahora()),
        Err(ErrorCertificado::AlgoritmoNoPermitido)
    );
    assert_eq!(
        ancla.validar(&cert(HOJA_RSA1024), &[], ahora()),
        Err(ErrorCertificado::LlaveNoSoportada)
    );
    assert_eq!(
        ancla.validar(&cert(HOJA_DE_RAIZ1024), &[], ahora()),
        Err(ErrorCertificado::LlaveNoSoportada)
    );
    // La raíz RSA-1024 tampoco vale como hoja ni como raíz.
    assert_eq!(
        ancla.validar(&cert(RAIZ1024), &[], ahora()),
        Err(ErrorCertificado::LlaveNoSoportada)
    );
    // Control: la raíz 2048 sí valida (es su propia raíz).
    assert_eq!(
        ancla.validar(&cert(RAIZ2048), &[], ahora()).unwrap().len(),
        1
    );
    // verificar_rsa con llave RSA-1024: error explícito (no `Ok(false)`).
    assert_eq!(
        cert(HOJA_RSA1024).verificar_rsa(AlgoritmoFirma::RsaSha256, b"x", &[0; 128]),
        Err(ErrorCertificado::LlaveNoSoportada)
    );
}

#[test]
fn ancla_por_defecto_exige_crl() {
    let pki = PkiPruebas::global();
    assert!(pki.ancla().exige_crl());
    let sin = AnclaConfianza::nueva(
        vec![pki.raiz.clone()],
        vec![pki.subordinada.clone()],
        vec![],
    );
    assert!(sin.exige_crl());
    assert_eq!(
        sin.validar(&pki.vigente.certificado, &[], ahora()),
        Err(ErrorCertificado::SinCrl)
    );
    let dev = AnclaConfianza::sin_crl_solo_desarrollo(
        vec![pki.raiz.clone()],
        vec![pki.subordinada.clone()],
    );
    assert!(!dev.exige_crl());
    assert_eq!(
        dev.validar(&pki.vigente.certificado, &[], ahora())
            .unwrap()
            .len(),
        3
    );
}

#[test]
fn se_usa_la_crl_vigente_mas_reciente() {
    let pki = PkiPruebas::global();
    let t = ahora();
    let revocado: &[u8] = &[0x3A, 0x0F, 0x0F];
    let anclar = |crls: Vec<fe_crypto::Crl>| {
        let mut v = crls;
        v.push(pki.crl_raiz.clone());
        AnclaConfianza::nueva(vec![pki.raiz.clone()], vec![pki.subordinada.clone()], v)
    };
    let vieja_sin = pki
        .crl_subordinada(t - Duration::days(10), t + Duration::days(20), &[])
        .unwrap();
    let nueva_con = pki
        .crl_subordinada(t - Duration::hours(2), t + Duration::days(20), &[revocado])
        .unwrap();
    // La más reciente revoca: revocado aunque la vieja no lo diga, en
    // cualquier orden.
    for crls in [
        vec![vieja_sin.clone(), nueva_con.clone()],
        vec![nueva_con.clone(), vieja_sin.clone()],
    ] {
        assert!(matches!(
            anclar(crls).validar(&pki.revocado.certificado, &[], t),
            Err(ErrorCertificado::Revocado { .. })
        ));
    }
    // CRL vencida (nextUpdate pasado) sola: no vigente.
    let vencida = pki
        .crl_subordinada(t - Duration::days(40), t - Duration::days(1), &[])
        .unwrap();
    assert_eq!(
        anclar(vec![vencida.clone()]).validar(&pki.vigente.certificado, &[], t),
        Err(ErrorCertificado::CrlInvalida)
    );
    // Una vencida y una vigente: se usa la vigente.
    assert_eq!(
        anclar(vec![vencida, vieja_sin])
            .validar(&pki.vigente.certificado, &[], t)
            .unwrap()
            .len(),
        3
    );
    // CRL futura (thisUpdate posterior): no vigente.
    let futura = pki
        .crl_subordinada(t + Duration::days(1), t + Duration::days(20), &[])
        .unwrap();
    assert_eq!(
        anclar(vec![futura]).validar(&pki.vigente.certificado, &[], t),
        Err(ErrorCertificado::CrlInvalida)
    );
}

#[test]
fn debug_sin_datos_del_sujeto() {
    let pki = PkiPruebas::global();
    let c = &pki.vigente.certificado;
    let d = format!("{c:?}");
    assert!(d.contains(c.serial()), "{d}");
    assert!(!d.contains("EMPRESA DE PRUEBAS"), "{d}");
    assert!(!d.contains("900000001"), "{d}");
    let d = format!("{:?}", pki.cadena(&pki.vigente).unwrap());
    assert!(!d.contains("EMPRESA DE PRUEBAS"), "{d}");
}

// --- Firmador cuya llave no corresponde al certificado ----------------------

/// Firma con la llave del firmante vigente pero declara la cadena de otro
/// (como una llave rotada en Vault o un HSM mal configurado).
struct Desparejo {
    llave: fe_crypto::firmador::FirmadorMemoria,
    cadena: CadenaCertificados,
}

impl Signer for Desparejo {
    fn cadena(&self) -> &CadenaCertificados {
        &self.cadena
    }
    fn firmar(&self, mensaje: &[u8]) -> Result<Vec<u8>, ErrorFirmador> {
        self.llave.firmar(mensaje)
    }
}

const DOC: &str = r#"<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2" xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2" xmlns:ext="urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2"><ext:UBLExtensions><ext:UBLExtension><ext:ExtensionContent></ext:ExtensionContent></ext:UBLExtension></ext:UBLExtensions><cbc:IssueDate>2026-12-18</cbc:IssueDate></Invoice>"#;
const INSTANTE: OffsetDateTime = datetime!(2026-12-18 09:00:00 -5);

fn pos() -> usize {
    DOC.find("<ext:ExtensionContent>").unwrap() + "<ext:ExtensionContent>".len()
}

#[test]
fn llave_que_no_corresponde_al_certificado() {
    let pki = PkiPruebas::global();
    let f = Desparejo {
        llave: pki.firmador(&pki.vigente).unwrap(),
        cadena: pki.cadena(&pki.sin_no_repudio).unwrap(),
    };
    assert_eq!(
        firmar_enveloped(
            DOC.as_bytes(),
            pos(),
            Some(date!(2026 - 12 - 18)),
            &f,
            &OpcionesFirma::en(INSTANTE)
        ),
        Err(ErrorFirma::ValorFirma)
    );
    let op = OpcionesSobre {
        accion: "http://wcf.dian.colombia/IWcfDianCustomerServices/GetStatus".into(),
        para: "https://vpfe-hab.dian.gov.co/WcfDianCustomerServices.svc".into(),
        instante: ahora(),
        vigencia: VIGENCIA_TIMESTAMP,
        id: None,
    };
    assert_eq!(
        firmar_sobre(b"<wcf:GetStatus/>", &f, &op),
        Err(ErrorFirma::ValorFirma)
    );
}

// --- Ubicación de ds:Signature (§10.8) e Id (DC01) --------------------------

fn firmado() -> Vec<u8> {
    let pki = PkiPruebas::global();
    firmar_enveloped(
        DOC.as_bytes(),
        pos(),
        Some(date!(2026 - 12 - 18)),
        &pki.firmador(&pki.vigente).unwrap(),
        &OpcionesFirma::en(INSTANTE),
    )
    .unwrap()
}

fn verificar(x: &[u8]) -> Result<fe_crypto::FirmaVerificada, ErrorFirma> {
    verificar_firma_con(
        x,
        &PkiPruebas::global().ancla(),
        &OpcionesVerificacion::en(ahora()),
    )
}

#[test]
fn ubicacion_e_id_de_la_firma() {
    let x = firmado();
    verificar(&x).unwrap();
    let s = std::str::from_utf8(&x).unwrap();
    let i = s.find("<ds:Signature ").unwrap();
    let k = s.find("</ds:Signature>").unwrap() + "</ds:Signature>".len();
    let firma = &s[i..k];
    let sin_firma = format!("{}{}", &s[..i], &s[k..]);
    // La misma firma (bytes idénticos) movida a otros lugares. El digest
    // del documento seguiría igual (enveloped), por eso debe rechazarse por
    // ubicación.
    let fuera_de_extension = sin_firma.replacen("</Invoice>", &format!("{firma}</Invoice>"), 1);
    let en_otra = sin_firma.replacen(
        "<ext:UBLExtensions>",
        &format!("<ext:UBLExtensions><ext:UBLExtension><ext:ExtensionContent><x:Otro xmlns:x=\"urn:x\">{firma}</x:Otro></ext:ExtensionContent></ext:UBLExtension>"),
        1,
    );
    for malo in [fuera_de_extension, en_otra] {
        assert!(
            matches!(verificar(malo.as_bytes()), Err(ErrorFirma::Estructura(m)) if m.contains("fuera de")),
            "{:?}",
            verificar(malo.as_bytes())
        );
    }
    // Sin Id (DC01): se quita solo el atributo de ds:Signature.
    let t = &s[s.find("Target=\"#").unwrap() + 9..];
    let base = &t[..t.find('"').unwrap()];
    let sin_id = s.replacen(&format!(" Id=\"{base}\">"), ">", 1);
    assert_ne!(sin_id, s);
    assert_eq!(
        verificar(sin_id.as_bytes()),
        Err(ErrorFirma::Estructura("ds:Signature sin Id"))
    );
}

/// La autofirma del ancla no se verifica: una raíz autofirmada con SHA-1 es
/// aceptable. Lo que se exige SHA-2 son las firmas verificadas, incluida la
/// de la raíz sobre una subordinada.
#[test]
fn raiz_autofirmada_sha1() {
    let ancla = AnclaConfianza::sin_crl_solo_desarrollo(vec![cert(RAIZ_SHA1)], vec![]);
    // Raíz SHA-1 + hoja SHA-256: aceptada.
    assert_eq!(
        ancla
            .validar(&cert(HOJA_DE_RAIZ_SHA1), &[], ahora())
            .unwrap()
            .len(),
        2
    );
    // Raíz SHA-1 + subordinada firmada por la raíz con SHA-1: rechazada (como
    // hoja y como intermedia de una hoja SHA-256).
    assert_eq!(
        ancla.validar(&cert(SUB_SHA1), &[], ahora()),
        Err(ErrorCertificado::AlgoritmoNoPermitido)
    );
    assert_eq!(
        ancla.validar(&cert(HOJA_DE_SUB_SHA1), &[cert(SUB_SHA1)], ahora()),
        Err(ErrorCertificado::AlgoritmoNoPermitido)
    );
    // Control: subordinada SHA-256 bajo la misma raíz SHA-1: aceptada.
    assert_eq!(
        ancla
            .validar(&cert(HOJA_DE_SUB_SHA256), &[cert(SUB_SHA256)], ahora())
            .unwrap()
            .len(),
        3
    );
    // La raíz sola sigue siendo su propia cadena.
    assert_eq!(
        ancla.validar(&cert(RAIZ_SHA1), &[], ahora()).unwrap().len(),
        1
    );
    // Y la exigencia de RSA >= 2048 sigue aplicando a la raíz.
    let debil = AnclaConfianza::sin_crl_solo_desarrollo(vec![cert(RAIZ1024)], vec![]);
    assert_eq!(
        debil.validar(&cert(RAIZ1024), &[], ahora()),
        Err(ErrorCertificado::LlaveNoSoportada)
    );
}
