#    Licensed under the Apache License, Version 2.0 (the "License"); you may
#    not use this file except in compliance with the License. You may obtain
#    a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
#    WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
#    License for the specific language governing permissions and limitations
#    under the License.

import base64
import datetime
from unittest import mock

from castellan.common.exception import KeyManagerError
from castellan.common.exception import ManagedObjectNotFoundError
import cryptography.exceptions as crypto_exceptions
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import dsa
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric import rsa
from oslo_utils import timeutils

from cursive import exception
from cursive import signature_utils
from cursive.tests import base

TEST_RSA_PRIVATE_KEY = rsa.generate_private_key(
    public_exponent=3, key_size=1024, backend=default_backend()
)

# secp521r1 is assumed to be available on all supported platforms
TEST_ECC_PRIVATE_KEY = ec.generate_private_key(
    ec.SECP521R1(), default_backend()
)

TEST_DSA_PRIVATE_KEY = dsa.generate_private_key(
    key_size=3072, backend=default_backend()
)

# Required image property names
(SIGNATURE, HASH_METHOD, KEY_TYPE, CERT_UUID) = (
    signature_utils.SIGNATURE,
    signature_utils.HASH_METHOD,
    signature_utils.KEY_TYPE,
    signature_utils.CERT_UUID,
)


class FakeKeyManager:
    def __init__(self):
        self.certs = {
            'invalid_format_cert': FakeCastellanCertificate('A' * 256, 'BLAH'),
            'valid_format_cert': FakeCastellanCertificate('A' * 256, 'X.509'),
            'empty_cert': FakeCastellanCertificate(None, 'X.509'),
            'invalid-cert-uuid': ManagedObjectNotFoundError(),
        }

    def get(self, context, cert_uuid):
        cert = self.certs.get(cert_uuid)

        if cert is None:
            raise KeyManagerError("No matching certificate found.")
        if isinstance(cert, ManagedObjectNotFoundError):
            raise cert

        return cert


class FakeCastellanCertificate:
    def __init__(self, data, cert_format):
        self.data = data
        self.cert_format = cert_format

    @property
    def format(self):
        return self.cert_format

    def get_encoded(self):
        return self.data


class FakeCryptoCertificate:
    def __init__(
        self,
        pub_key=TEST_RSA_PRIVATE_KEY.public_key(),
        not_valid_before_utc=(
            timeutils.utcnow(True) - datetime.timedelta(hours=1)
        ),
        not_valid_after_utc=(
            timeutils.utcnow(True) + datetime.timedelta(hours=2)
        ),
    ):
        self.pub_key = pub_key
        self.cert_not_valid_before_utc = not_valid_before_utc
        self.cert_not_valid_after_utc = not_valid_after_utc

    def public_key(self):
        return self.pub_key

    @property
    def not_valid_before_utc(self):
        return self.cert_not_valid_before_utc

    @property
    def not_valid_after_utc(self):
        return self.cert_not_valid_after_utc


class TestSignatureUtils(base.TestCase):
    """Test methods of signature_utils"""

    def _generate_mldsa_key(self, private_key_type):
        try:
            return private_key_type.generate()
        except crypto_exceptions.UnsupportedAlgorithm:
            self.skipTest('ML-DSA key generation is not supported')

    def test_should_create_verifier(self):
        image_props = {
            CERT_UUID: 'CERT_UUID',
            HASH_METHOD: 'HASH_METHOD',
            SIGNATURE: 'SIGNATURE',
            KEY_TYPE: 'SIG_KEY_TYPE',
        }
        self.assertTrue(signature_utils.should_create_verifier(image_props))

    def test_should_create_verifier_fail(self):
        bad_image_properties = [
            {
                CERT_UUID: 'CERT_UUID',
                HASH_METHOD: 'HASH_METHOD',
                SIGNATURE: 'SIGNATURE',
            },
            {
                CERT_UUID: 'CERT_UUID',
                HASH_METHOD: 'HASH_METHOD',
                KEY_TYPE: 'SIG_KEY_TYPE',
            },
            {
                CERT_UUID: 'CERT_UUID',
                SIGNATURE: 'SIGNATURE',
                KEY_TYPE: 'SIG_KEY_TYPE',
            },
            {
                HASH_METHOD: 'HASH_METHOD',
                SIGNATURE: 'SIGNATURE',
                KEY_TYPE: 'SIG_KEY_TYPE',
            },
        ]

        for bad_props in bad_image_properties:
            result = signature_utils.should_create_verifier(bad_props)
            self.assertFalse(result)

    def test_create_verifier_invalid_public_key_type(self):
        key_type = signature_utils.SignatureKeyType.lookup(
            signature_utils.RSA_PSS
        )
        self.assertRaisesRegex(
            exception.SignatureVerificationError,
            'Invalid public key type for signature key type: RSA-PSS',
            key_type.create_verifier,
            b'signature',
            signature_utils.HASH_METHODS['SHA-256'],
            TEST_ECC_PRIVATE_KEY.public_key(),
        )

    @mock.patch('cursive.signature_utils.get_public_key')
    def test_verify_signature_PSS(self, mock_get_pub_key):
        data = b'224626ae19824466f2a7f39ab7b80f7f'
        mock_get_pub_key.return_value = TEST_RSA_PRIVATE_KEY.public_key()
        for hash_name, hash_alg in signature_utils.HASH_METHODS.items():
            sig = TEST_RSA_PRIVATE_KEY.sign(
                data,
                padding.PSS(
                    mgf=padding.MGF1(hash_alg),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hash_alg,
            )
            signature = base64.b64encode(sig)
            img_sig_cert_uuid = 'fea14bc2-d75f-4ba5-bccc-b5c924ad0693'
            verifier = signature_utils.get_verifier(
                None,
                img_sig_cert_uuid,
                hash_name,
                signature,
                signature_utils.RSA_PSS,
            )
            verifier.update(data)
            verifier.verify()

    @mock.patch('cursive.signature_utils.get_public_key')
    def test_verify_signature_ECC(self, mock_get_pub_key):
        data = b'224626ae19824466f2a7f39ab7b80f7f'
        # test every ECC curve
        for curve in signature_utils.ECC_CURVES:
            key_type_name = 'ECC_' + curve.name.upper()
            try:
                signature_utils.SignatureKeyType.lookup(key_type_name)
            except exception.SignatureVerificationError:
                import warnings

                warnings.warn(f"ECC curve '{curve.name}' not supported")
                continue

            # Create a private key to use
            private_key = ec.generate_private_key(curve, default_backend())
            mock_get_pub_key.return_value = private_key.public_key()
            for hash_name, hash_alg in signature_utils.HASH_METHODS.items():
                sig = private_key.sign(data, ec.ECDSA(hash_alg))
                signature = base64.b64encode(sig)
                img_sig_cert_uuid = 'fea14bc2-d75f-4ba5-bccc-b5c924ad0693'
                verifier = signature_utils.get_verifier(
                    None,
                    img_sig_cert_uuid,
                    hash_name,
                    signature,
                    key_type_name,
                )
                verifier.update(data)
                verifier.verify()

    @mock.patch('cursive.signature_utils.get_public_key')
    def test_verify_signature_DSA(self, mock_get_pub_key):
        data = b'224626ae19824466f2a7f39ab7b80f7f'
        mock_get_pub_key.return_value = TEST_DSA_PRIVATE_KEY.public_key()
        for hash_name, hash_alg in signature_utils.HASH_METHODS.items():
            sig = TEST_DSA_PRIVATE_KEY.sign(data, hash_alg)
            signature = base64.b64encode(sig)
            img_sig_cert_uuid = 'fea14bc2-d75f-4ba5-bccc-b5c924ad0693'
            verifier = signature_utils.get_verifier(
                None,
                img_sig_cert_uuid,
                hash_name,
                signature,
                signature_utils.DSA,
            )
            verifier.update(data)
            verifier.verify()

    @mock.patch('cursive.signature_utils.get_public_key')
    def test_verify_signature_MLDSA(self, mock_get_pub_key):
        data = b'224626ae19824466f2a7f39ab7b80f7f'
        private_key = self._generate_mldsa_key(mldsa.MLDSA65PrivateKey)
        public_key = private_key.public_key()
        mock_get_pub_key.return_value = public_key

        # Sign over the same "external mu" representative that
        # MLDSAVerifier.verify() will recompute via MLDSAMuHasher.
        hasher = mldsa.MLDSAMuHasher(public_key)
        hasher.update(data)
        mu = hasher.finalize()
        sig = private_key.sign_mu(mu)
        signature = base64.b64encode(sig)

        img_sig_cert_uuid = 'fea14bc2-d75f-4ba5-bccc-b5c924ad0693'
        # hash_method is unused by ML-DSA verification itself, but is
        # still a required image property, so any valid HASH_METHODS
        # entry works here.
        verifier = signature_utils.get_verifier(
            None,
            img_sig_cert_uuid,
            'SHA-256',
            signature,
            signature_utils.ML_DSA_65,
        )
        verifier.update(data)
        verifier.verify()

    def _verify_mldsa_variant(self, key_type, private_key_type):
        """Helper to verify ML-DSA-44/65/87 with same external-mu flow."""
        private_key = self._generate_mldsa_key(private_key_type)
        data = b'224626ae19824466f2a7f39ab7b80f7f'
        public_key = private_key.public_key()
        with mock.patch(
            'cursive.signature_utils.get_public_key',
            return_value=public_key,
        ):
            hasher = mldsa.MLDSAMuHasher(public_key)
            hasher.update(data)
            mu = hasher.finalize()
            sig = private_key.sign_mu(mu)
            signature = base64.b64encode(sig)
            verifier = signature_utils.get_verifier(
                None,
                'fea14bc2-d75f-4ba5-bccc-b5c924ad0693',
                'SHA-256',
                signature,
                key_type,
            )
            verifier.update(data)
            verifier.verify()

    def test_verify_signature_MLDSA_44(self):
        self._verify_mldsa_variant(
            signature_utils.ML_DSA_44, mldsa.MLDSA44PrivateKey
        )

    def test_verify_signature_MLDSA_87(self):
        self._verify_mldsa_variant(
            signature_utils.ML_DSA_87, mldsa.MLDSA87PrivateKey
        )

    @mock.patch('cursive.signature_utils.get_public_key')
    def test_verify_signature_MLDSA_bad_signature(self, mock_get_pub_key):
        data = b'224626ae19824466f2a7f39ab7b80f7f'
        private_key = self._generate_mldsa_key(mldsa.MLDSA65PrivateKey)
        public_key = private_key.public_key()
        mock_get_pub_key.return_value = public_key
        img_sig_cert_uuid = 'fea14bc2-d75f-4ba5-bccc-b5c924ad0693'
        verifier = signature_utils.get_verifier(
            None,
            img_sig_cert_uuid,
            'SHA-256',
            base64.b64encode(b'A' * 3309),
            signature_utils.ML_DSA_65,
        )
        verifier.update(data)
        self.assertRaises(crypto_exceptions.InvalidSignature, verifier.verify)

    @mock.patch('cursive.signature_utils.get_public_key')
    def test_verify_signature_bad_signature(self, mock_get_pub_key):
        data = b'224626ae19824466f2a7f39ab7b80f7f'
        mock_get_pub_key.return_value = TEST_RSA_PRIVATE_KEY.public_key()
        img_sig_cert_uuid = 'fea14bc2-d75f-4ba5-bccc-b5c924ad0693'
        verifier = signature_utils.get_verifier(
            None, img_sig_cert_uuid, 'SHA-256', 'BLAH', signature_utils.RSA_PSS
        )
        verifier.update(data)
        self.assertRaises(crypto_exceptions.InvalidSignature, verifier.verify)

    def test_get_verifier_invalid_image_props(self):
        self.assertRaisesRegex(
            exception.SignatureVerificationError,
            'Required image properties for signature'
            ' verification do not exist. Cannot verify'
            ' signature. Missing property: .*',
            signature_utils.get_verifier,
            None,
            None,
            'SHA-256',
            'BLAH',
            signature_utils.RSA_PSS,
        )

    @mock.patch('cursive.signature_utils.get_public_key')
    def test_verify_signature_bad_sig_key_type(self, mock_get_pub_key):
        mock_get_pub_key.return_value = TEST_RSA_PRIVATE_KEY.public_key()
        img_sig_cert_uuid = 'fea14bc2-d75f-4ba5-bccc-b5c924ad0693'
        self.assertRaisesRegex(
            exception.SignatureVerificationError,
            'Invalid signature key type: .*',
            signature_utils.get_verifier,
            None,
            img_sig_cert_uuid,
            'SHA-256',
            'BLAH',
            'BLAH',
        )

    @mock.patch('cursive.signature_utils.get_public_key')
    def test_get_verifier_none(self, mock_get_pub_key):
        mock_get_pub_key.return_value = None
        img_sig_cert_uuid = 'fea14bc2-d75f-4ba5-bccc-b5c924ad0693'
        self.assertRaisesRegex(
            exception.SignatureVerificationError,
            'Error occurred while creating the verifier',
            signature_utils.get_verifier,
            None,
            img_sig_cert_uuid,
            'SHA-256',
            'BLAH',
            signature_utils.RSA_PSS,
        )

    def test_get_signature(self):
        signature = b'A' * 256
        data = base64.b64encode(signature)
        self.assertEqual(signature, signature_utils.get_signature(data))

    def test_get_signature_fail(self):
        self.assertRaisesRegex(
            exception.SignatureVerificationError,
            'The signature data was not properly encoded using base64',
            signature_utils.get_signature,
            '///',
        )

    def test_get_hash_method(self):
        hash_dict = signature_utils.HASH_METHODS
        for hash_name in hash_dict.keys():
            hash_class = signature_utils.get_hash_method(hash_name).__class__
            self.assertIsInstance(hash_dict[hash_name], hash_class)

    def test_get_hash_method_fail(self):
        self.assertRaisesRegex(
            exception.SignatureVerificationError,
            'Invalid signature hash method: .*',
            signature_utils.get_hash_method,
            'SHA-2',
        )

    def test_signature_key_type_lookup(self):
        for sig_format in [
            signature_utils.RSA_PSS,
            signature_utils.DSA,
            signature_utils.ML_DSA_44,
            signature_utils.ML_DSA_65,
            signature_utils.ML_DSA_87,
        ]:
            sig_key_type = signature_utils.SignatureKeyType.lookup(sig_format)
            self.assertIsInstance(
                sig_key_type, signature_utils.SignatureKeyType
            )
            self.assertEqual(sig_format, sig_key_type.name)

    def test_signature_key_type_lookup_fail(self):
        self.assertRaisesRegex(
            exception.SignatureVerificationError,
            'Invalid signature key type: .*',
            signature_utils.SignatureKeyType.lookup,
            'RSB-PSS',
        )

    @mock.patch('cursive.signature_utils.get_certificate')
    @mock.patch('cursive.certificate_utils.verify_certificate')
    def test_get_public_key_rsa(self, mock_verify_cert, mock_get_cert):
        fake_cert = FakeCryptoCertificate()
        mock_get_cert.return_value = fake_cert
        sig_key_type = signature_utils.SignatureKeyType.lookup(
            signature_utils.RSA_PSS
        )
        result_pub_key = signature_utils.get_public_key(
            None, 'certificate-uuid', sig_key_type
        )
        self.assertEqual(fake_cert.public_key(), result_pub_key)

    @mock.patch('cursive.signature_utils.get_certificate')
    @mock.patch('cursive.certificate_utils.verify_certificate')
    def test_get_public_key_ecc(self, mock_verify_cert, mock_get_cert):
        fake_cert = FakeCryptoCertificate(TEST_ECC_PRIVATE_KEY.public_key())
        mock_get_cert.return_value = fake_cert
        sig_key_type = signature_utils.SignatureKeyType.lookup('ECC_SECP521R1')
        result_pub_key = signature_utils.get_public_key(
            None, 'certificate-uuid', sig_key_type
        )
        self.assertEqual(fake_cert.public_key(), result_pub_key)

    @mock.patch('cursive.signature_utils.get_certificate')
    @mock.patch('cursive.certificate_utils.verify_certificate')
    def test_get_public_key_dsa(self, mock_verify_cert, mock_get_cert):
        fake_cert = FakeCryptoCertificate(TEST_DSA_PRIVATE_KEY.public_key())
        mock_get_cert.return_value = fake_cert
        sig_key_type = signature_utils.SignatureKeyType.lookup(
            signature_utils.DSA
        )
        result_pub_key = signature_utils.get_public_key(
            None, 'certificate-uuid', sig_key_type
        )
        self.assertEqual(fake_cert.public_key(), result_pub_key)

    @mock.patch('cursive.signature_utils.get_certificate')
    @mock.patch('cursive.certificate_utils.verify_certificate')
    def test_get_public_key_mldsa(self, mock_verify_cert, mock_get_cert):
        private_key = self._generate_mldsa_key(mldsa.MLDSA65PrivateKey)
        fake_cert = FakeCryptoCertificate(private_key.public_key())
        mock_get_cert.return_value = fake_cert
        sig_key_type = signature_utils.SignatureKeyType.lookup(
            signature_utils.ML_DSA_65
        )
        result_pub_key = signature_utils.get_public_key(
            None, 'certificate-uuid', sig_key_type
        )
        self.assertEqual(fake_cert.public_key(), result_pub_key)

    @mock.patch('cursive.signature_utils.get_certificate')
    @mock.patch('cursive.certificate_utils.verify_certificate')
    def test_get_public_key_invalid_key(
        self, mock_verify_certificate, mock_get_certificate
    ):
        bad_pub_key = 'A' * 256
        mock_get_certificate.return_value = FakeCryptoCertificate(bad_pub_key)
        sig_key_type = signature_utils.SignatureKeyType.lookup(
            signature_utils.RSA_PSS
        )
        self.assertRaisesRegex(
            exception.SignatureVerificationError,
            'Invalid public key type for signature key type: .*',
            signature_utils.get_public_key,
            None,
            None,
            sig_key_type,
        )

    @mock.patch('cryptography.x509.load_der_x509_certificate')
    @mock.patch('castellan.key_manager.API', return_value=FakeKeyManager())
    def test_get_certificate(self, mock_key_manager_API, mock_load_cert):
        cert_uuid = 'valid_format_cert'
        x509_cert = FakeCryptoCertificate()
        mock_load_cert.return_value = x509_cert
        self.assertEqual(
            x509_cert, signature_utils.get_certificate(None, cert_uuid)
        )

    @mock.patch('castellan.key_manager.API', return_value=FakeKeyManager())
    def test_get_certificate_without_encoded_data(self, mock_key_manager_API):
        self.assertRaisesRegex(
            exception.SignatureVerificationError,
            'Certificate has no encoded data: empty_cert',
            signature_utils.get_certificate,
            None,
            'empty_cert',
        )

    @mock.patch('castellan.key_manager.API', return_value=FakeKeyManager())
    def test_get_certificate_key_manager_fail(self, mock_key_manager_API):
        bad_cert_uuid = 'fea14bc2-d75f-4ba5-bccc-b5c924ad0695'
        self.assertRaisesRegex(
            exception.SignatureVerificationError,
            'Unable to retrieve certificate with ID: .*',
            signature_utils.get_certificate,
            None,
            bad_cert_uuid,
        )

    @mock.patch('castellan.key_manager.API', return_value=FakeKeyManager())
    def test_get_certificate_invalid_format(self, mock_API):
        cert_uuid = 'invalid_format_cert'
        self.assertRaisesRegex(
            exception.SignatureVerificationError,
            'Invalid certificate format: .*',
            signature_utils.get_certificate,
            None,
            cert_uuid,
        )

    @mock.patch('castellan.key_manager.API', return_value=FakeKeyManager())
    def test_get_certificate_id_not_exist(self, mock_key_manager):
        bad_cert_uuid = 'invalid-cert-uuid'
        self.assertRaisesRegex(
            exception.SignatureVerificationError,
            'Certificate not found with ID: .*',
            signature_utils.get_certificate,
            None,
            bad_cert_uuid,
        )
