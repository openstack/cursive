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

"""Support signature verification."""

from __future__ import annotations

import binascii
from collections.abc import Callable, Mapping
from typing import ClassVar, TypeVar

from castellan.common.credentials import credential
from castellan.common.exception import KeyManagerError
from castellan.common.exception import ManagedObjectNotFoundError
from castellan import key_manager
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import dsa
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes
from cryptography import x509
from oslo_context import context as oslo_context
from oslo_log import log as logging
from oslo_serialization import base64

from cursive import exception
from cursive.i18n import _
from cursive import verifiers

LOG = logging.getLogger(__name__)


Context = credential.Credential | oslo_context.RequestContext
PublicKey = (
    rsa.RSAPublicKey
    | dsa.DSAPublicKey
    | ec.EllipticCurvePublicKey
    | verifiers.MLDSAPublicKey
)
_KeyT = TypeVar(
    '_KeyT',
    rsa.RSAPublicKey,
    dsa.DSAPublicKey,
    ec.EllipticCurvePublicKey,
    mldsa.MLDSA44PublicKey,
    mldsa.MLDSA65PublicKey,
    mldsa.MLDSA87PublicKey,
)


HASH_METHODS: dict[str, hashes.HashAlgorithm] = {
    'SHA-224': hashes.SHA224(),
    'SHA-256': hashes.SHA256(),
    'SHA-384': hashes.SHA384(),
    'SHA-512': hashes.SHA512(),
}

# Currently supported signature key types
# RSA Options
RSA_PSS = 'RSA-PSS'
# DSA Options
DSA = 'DSA'
# ML-DSA Options (FIPS 204 post-quantum signatures)
ML_DSA_44 = 'ML-DSA-44'
ML_DSA_65 = 'ML-DSA-65'
ML_DSA_87 = 'ML-DSA-87'

# Binary curves (SECT*) were removed in cryptography 47.0.0; look curves up
# defensively so import never fails (the loop below skips unsupported ones).
# (LP: #2155838)
_ECC_CURVE_NAMES = (
    'SECT571K1',
    'SECT409K1',
    'SECT571R1',
    'SECT409R1',
    'SECP521R1',
    'SECP384R1',
)
ECC_CURVES = tuple(
    getattr(ec, name)() for name in _ECC_CURVE_NAMES if hasattr(ec, name)
)

# These are the currently supported certificate formats
X_509 = 'X.509'

CERTIFICATE_FORMATS = {
    X_509,
}

# These are the currently supported MGF formats, used for RSA-PSS signatures
MASK_GEN_ALGORITHMS = {
    'MGF1': padding.MGF1,
}


# Required image property names
(SIGNATURE, HASH_METHOD, KEY_TYPE, CERT_UUID) = (
    'img_signature',
    'img_signature_hash_method',
    'img_signature_key_type',
    'img_signature_certificate_uuid',
)


class SignatureKeyType:
    REGISTERED_TYPES: ClassVar[dict[str, SignatureKeyType]] = {}

    def __init__(
        self,
        name: str,
        public_key_type: type[PublicKey],
        create_verifier: Callable[
            [bytes | None, hashes.HashAlgorithm | None, PublicKey | None],
            verifiers.Verifier | None,
        ],
    ) -> None:
        self.name = name
        self.public_key_type = public_key_type
        self.create_verifier = create_verifier

    @classmethod
    def register(
        cls,
        name: str,
        public_key_type: type[_KeyT],
        create_verifier: Callable[
            [bytes | None, hashes.HashAlgorithm | None, _KeyT | None],
            verifiers.Verifier | None,
        ],
    ) -> None:
        """Register a signature key type.

        :param name: the name of the signature key type
        :param public_key_type: e.g. RSAPublicKey, DSAPublicKey, etc.
        :param create_verifier: a function to create a verifier for this type
        """

        def checked_create_verifier(
            signature: bytes | None,
            hash_method: hashes.HashAlgorithm | None,
            public_key: PublicKey | None,
        ) -> verifiers.Verifier | None:
            if public_key is not None and not isinstance(
                public_key, public_key_type
            ):
                raise exception.SignatureVerificationError(
                    reason=_(
                        'Invalid public key type for signature key type: %s'
                    )
                    % name
                )
            return create_verifier(signature, hash_method, public_key)

        cls.REGISTERED_TYPES[name] = cls(
            name, public_key_type, checked_create_verifier
        )

    @classmethod
    def lookup(cls, name: str) -> SignatureKeyType:
        """Look up the signature key type.

        :param name: the name of the signature key type
        :returns: the SignatureKeyType object
        :raises: SignatureVerificationError if signature key type is invalid
        """
        if name not in cls.REGISTERED_TYPES:
            raise exception.SignatureVerificationError(
                reason=_('Invalid signature key type: %s') % name
            )
        return cls.REGISTERED_TYPES[name]


# each key type will require its own verifier
def create_verifier_for_pss(
    signature: bytes | None,
    hash_method: hashes.HashAlgorithm | None,
    public_key: rsa.RSAPublicKey | None,
) -> verifiers.RSAVerifier | None:
    """Create the verifier to use when the key type is RSA-PSS.

    :param signature: the decoded signature to use
    :param hash_method: the hash method to use, as a cryptography object
    :param public_key: the public key to use, as a cryptography object
    :raises: SignatureVerificationError if the RSA-PSS specific properties
                                        are invalid
    :returns: the verifier to use to verify the signature for RSA-PSS
    """
    # confirm none of the inputs are None
    if not signature or not hash_method or not public_key:
        return None

    # default to MGF1
    mgf = padding.MGF1(hash_method)

    # default to max salt length
    salt_length = padding.PSS.MAX_LENGTH

    # return the verifier
    return verifiers.RSAVerifier(
        signature,
        hash_method,
        public_key,
        padding.PSS(mgf=mgf, salt_length=salt_length),
    )


def create_verifier_for_ecc(
    signature: bytes | None,
    hash_method: hashes.HashAlgorithm | None,
    public_key: ec.EllipticCurvePublicKey | None,
) -> verifiers.ECCVerifier | None:
    """Create the verifier to use when the key type is ECC_*.

    :param signature: the decoded signature to use
    :param hash_method: the hash method to use, as a cryptography object
    :param public_key: the public key to use, as a cryptography object
    :returns: the verifier to use to verify the signature for ECC_*.
    """
    # confirm none of the inputs are None
    if not signature or not hash_method or not public_key:
        return None

    # return the verifier
    return verifiers.ECCVerifier(
        signature,
        hash_method,
        public_key,
    )


def create_verifier_for_dsa(
    signature: bytes | None,
    hash_method: hashes.HashAlgorithm | None,
    public_key: dsa.DSAPublicKey | None,
) -> verifiers.DSAVerifier | None:
    """Create the verifier to use when the key type is DSA

    :param signature: the decoded signature to use
    :param hash_method: the hash method to use, as a cryptography object
    :param public_key: the public key to use, as a cryptography object
    :returns: the verifier to use to verify the signature for DSA
    """
    # confirm none of the inputs are None
    if not signature or not hash_method or not public_key:
        return None

    # return the verifier
    return verifiers.DSAVerifier(
        signature,
        hash_method,
        public_key,
    )


def create_verifier_for_mldsa(
    signature: bytes | None,
    hash_method: hashes.HashAlgorithm | None,
    public_key: verifiers.MLDSAPublicKey | None,
) -> verifiers.MLDSAVerifier | None:
    """Create the verifier to use when the key type is ML-DSA-*.

    :param signature: the decoded signature to use
    :param hash_method: unused for ML-DSA (see MLDSAVerifier); accepted
                         only so this function matches the common
                         create_verifier signature
    :param public_key: the public key to use, as a cryptography object
    :returns: the verifier to use to verify the signature for ML-DSA-*.
    """
    # confirm none of the inputs are None (hash_method is not required by
    # ML-DSA itself, but is still required as an image property upstream of
    # this call, via should_create_verifier/get_verifier)
    if not signature or not hash_method or not public_key:
        return None

    # return the verifier
    return verifiers.MLDSAVerifier(
        signature,
        hash_method,
        public_key,
    )


# Abstract public key classes are used for isinstance checks, not constructed.
SignatureKeyType.register(
    RSA_PSS,
    rsa.RSAPublicKey,  # type: ignore[type-abstract]
    create_verifier_for_pss,
)
SignatureKeyType.register(
    DSA,
    dsa.DSAPublicKey,  # type: ignore[type-abstract]
    create_verifier_for_dsa,
)

# Register the ML-DSA parameter sets which are supported by the backend
# (cryptography raises UnsupportedAlgorithm from generate()/public_key
# construction if the backend, e.g. OpenSSL < 3.5, lacks ML-DSA support;
# that only surfaces when a key of that type is actually used, not here).
SignatureKeyType.register(
    ML_DSA_44,
    mldsa.MLDSA44PublicKey,  # type: ignore[type-abstract]
    create_verifier_for_mldsa,
)
SignatureKeyType.register(
    ML_DSA_65,
    mldsa.MLDSA65PublicKey,  # type: ignore[type-abstract]
    create_verifier_for_mldsa,
)
SignatureKeyType.register(
    ML_DSA_87,
    mldsa.MLDSA87PublicKey,  # type: ignore[type-abstract]
    create_verifier_for_mldsa,
)

# Register the elliptic curves which are supported by the backend
for curve in ECC_CURVES:
    if default_backend().elliptic_curve_supported(curve):
        SignatureKeyType.register(
            'ECC_' + curve.name.upper(),
            ec.EllipticCurvePublicKey,  # type: ignore[type-abstract]
            create_verifier_for_ecc,
        )


def should_create_verifier(
    image_properties: Mapping[str, object] | None,
) -> bool:
    """Determine whether a verifier should be created.

    Using the image properties, determine whether existing properties indicate
    that signature verification should be done.

    :param image_properties: the key-value properties about the image
    :return: True, if signature metadata properties exist, False otherwise
    """
    return (
        image_properties is not None
        and CERT_UUID in image_properties
        and HASH_METHOD in image_properties
        and SIGNATURE in image_properties
        and KEY_TYPE in image_properties
    )


def get_verifier(
    context: Context | None,
    img_signature_certificate_uuid: str,
    img_signature_hash_method: str,
    img_signature: str | bytes,
    img_signature_key_type: str,
) -> verifiers.Verifier:
    """Instantiate signature properties and use them to create a verifier.

    :param context: the user context for authentication
    :param img_signature_certificate_uuid:
           uuid of signing certificate stored in key manager
    :param img_signature_hash_method:
           string denoting hash method used to compute signature
    :param img_signature: string of base64 encoding of signature
    :param img_signature_key_type:
           string denoting type of keypair used to compute signature
    :returns: instance of
       cryptography.hazmat.primitives.asymmetric.AsymmetricVerificationContext
    :raises: SignatureVerificationError if we fail to build the verifier
    """
    image_meta_props = {
        'img_signature_uuid': img_signature_certificate_uuid,
        'img_signature_hash_method': img_signature_hash_method,
        'img_signature': img_signature,
        'img_signature_key_type': img_signature_key_type,
    }
    for key in image_meta_props.keys():
        if image_meta_props[key] is None:
            raise exception.SignatureVerificationError(
                reason=_(
                    'Required image properties for signature verification'
                    ' do not exist. Cannot verify signature. Missing'
                    ' property: %s'
                )
                % key
            )

    signature = get_signature(img_signature)
    hash_method = get_hash_method(img_signature_hash_method)
    signature_key_type = SignatureKeyType.lookup(img_signature_key_type)
    public_key = get_public_key(
        context, img_signature_certificate_uuid, signature_key_type
    )

    # create the verifier based on the signature key type
    verifier = signature_key_type.create_verifier(
        signature, hash_method, public_key
    )
    if verifier:
        return verifier
    else:
        # Error creating the verifier
        raise exception.SignatureVerificationError(
            reason=_('Error occurred while creating the verifier')
        )


def get_signature(signature_data: str | bytes) -> bytes:
    """Decode the signature data and returns the signature.

    :param signature_data: the base64-encoded signature data
    :returns: the decoded signature
    :raises: SignatureVerificationError if the signature data is malformatted
    """
    try:
        signature = base64.decode_as_bytes(signature_data)
    except (TypeError, binascii.Error):
        raise exception.SignatureVerificationError(
            reason=_(
                'The signature data was not properly encoded using base64'
            )
        )

    return signature


def get_hash_method(hash_method_name: str) -> hashes.HashAlgorithm:
    """Verify the hash method name and create the hash method.

    :param hash_method_name: the name of the hash method to retrieve
    :returns: the hash method, a cryptography object
    :raises: SignatureVerificationError if the hash method name is invalid
    """
    if hash_method_name not in HASH_METHODS:
        raise exception.SignatureVerificationError(
            reason=_('Invalid signature hash method: %s') % hash_method_name
        )

    return HASH_METHODS[hash_method_name]


def get_public_key(
    context: Context | None,
    signature_certificate_uuid: str,
    signature_key_type: SignatureKeyType,
) -> PublicKey:
    """Create the public key object from a retrieved certificate.

    :param context: the user context for authentication
    :param signature_certificate_uuid: the uuid to use to retrieve the
                                       certificate
    :param signature_key_type: a SignatureKeyType object
    :returns: the public key cryptography object
    :raises: SignatureVerificationError if public key format is invalid
    """
    certificate = get_certificate(context, signature_certificate_uuid)

    # Note that this public key could either be
    # RSAPublicKey, DSAPublicKey, or EllipticCurvePublicKey
    public_key = certificate.public_key()

    # Confirm the type is of the type expected based on the signature key type
    if not isinstance(public_key, signature_key_type.public_key_type):
        raise exception.SignatureVerificationError(
            reason=_('Invalid public key type for signature key type: %s')
            % signature_key_type.name
        )

    return public_key


def get_certificate(
    context: Context | None, signature_certificate_uuid: str
) -> x509.Certificate:
    """Create the certificate object from the retrieved certificate data.

    :param context: the user context for authentication
    :param signature_certificate_uuid: the uuid to use to retrieve the
                                       certificate
    :returns: the certificate cryptography object
    :raises: SignatureVerificationError if the retrieval fails or the format
             is invalid
    """
    keymgr_api = key_manager.API()

    try:
        # The certificate retrieved here is a castellan certificate object
        cert = keymgr_api.get(context, signature_certificate_uuid)
    except ManagedObjectNotFoundError as e:  # noqa: F841
        raise exception.SignatureVerificationError(
            reason=_('Certificate not found with ID: %s')
            % signature_certificate_uuid
        )
    except KeyManagerError as e:
        # The problem encountered may be backend-specific, since castellan
        # can use different backends.  Rather than importing all possible
        # backends here, the generic "Exception" is used.
        LOG.error(
            "Unable to retrieve certificate with ID %(id)s: %(e)s",
            {'id': signature_certificate_uuid, 'e': str(e)},
        )
        raise exception.SignatureVerificationError(
            reason=_('Unable to retrieve certificate with ID: %s')
            % signature_certificate_uuid
        )

    if cert.format not in CERTIFICATE_FORMATS:
        raise exception.SignatureVerificationError(
            reason=_('Invalid certificate format: %s') % cert.format
        )

    if cert.format == X_509:
        # castellan always encodes certificates in DER format
        cert_data = cert.get_encoded()
        if cert_data is None:
            raise exception.SignatureVerificationError(
                reason=_('Certificate has no encoded data: %s')
                % signature_certificate_uuid
            )
        certificate = x509.load_der_x509_certificate(
            cert_data, default_backend()
        )

    return certificate
