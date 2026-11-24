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

"""Wrap cryptography verify with verifier."""

from typing import Protocol

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import dsa
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric import utils
from cryptography.hazmat.primitives import hashes


MLDSAPublicKey = (
    mldsa.MLDSA44PublicKey | mldsa.MLDSA65PublicKey | mldsa.MLDSA87PublicKey
)


class Verifier(Protocol):
    """Streaming signature verification interface."""

    def update(self, data: bytes) -> None: ...

    def verify(self) -> None: ...


class RSAVerifier:
    def __init__(
        self,
        signature: bytes,
        hash_method: hashes.HashAlgorithm,
        public_key: rsa.RSAPublicKey,
        padding: asym_padding.AsymmetricPadding,
    ) -> None:
        self._signature = signature
        self._hash_method = hash_method
        self._public_key = public_key
        self._padding = padding
        self._hasher = hashes.Hash(hash_method, default_backend())

    def update(self, data: bytes) -> None:
        self._hasher.update(data)

    def verify(self) -> None:
        digest = self._hasher.finalize()
        self._public_key.verify(
            self._signature,
            digest,
            self._padding,
            utils.Prehashed(self._hash_method),
        )


class ECCVerifier:
    def __init__(
        self,
        signature: bytes,
        hash_method: hashes.HashAlgorithm,
        public_key: ec.EllipticCurvePublicKey,
    ) -> None:
        self._signature = signature
        self._hash_method = hash_method
        self._public_key = public_key
        self._hasher = hashes.Hash(hash_method, default_backend())

    def update(self, data: bytes) -> None:
        self._hasher.update(data)

    def verify(self) -> None:
        digest = self._hasher.finalize()
        self._public_key.verify(
            self._signature,
            digest,
            ec.ECDSA(utils.Prehashed(self._hash_method)),
        )


class DSAVerifier:
    def __init__(
        self,
        signature: bytes,
        hash_method: hashes.HashAlgorithm,
        public_key: dsa.DSAPublicKey,
    ) -> None:
        self._signature = signature
        self._hash_method = hash_method
        self._public_key = public_key
        self._hasher = hashes.Hash(hash_method, default_backend())

    def update(self, data: bytes) -> None:
        self._hasher.update(data)

    def verify(self) -> None:
        digest = self._hasher.finalize()
        self._public_key.verify(
            self._signature, digest, utils.Prehashed(self._hash_method)
        )


class MLDSAVerifier:
    """Verifier for ML-DSA (FIPS 204) signatures.

    ML-DSA does not support the Prehashed verification used by the other
    verifiers in this module. Instead, the message is hashed incrementally
    into the FIPS 204 "external mu" representative via MLDSAMuHasher, so
    callers can keep streaming data through update() without buffering the
    whole (potentially multi-GB) image in memory. hash_method is accepted
    only to match the common verifier/create_verifier signature used by
    signature_utils.SignatureKeyType; ML-DSA has no externally selectable
    hash algorithm, so it is unused here.
    """

    def __init__(
        self,
        signature: bytes,
        hash_method: hashes.HashAlgorithm,
        public_key: MLDSAPublicKey,
    ) -> None:
        self._signature = signature
        self._public_key = public_key
        self._hasher = mldsa.MLDSAMuHasher(public_key)

    def update(self, data: bytes) -> None:
        self._hasher.update(data)

    def verify(self) -> None:
        mu = self._hasher.finalize()
        self._public_key.verify_mu(self._signature, mu)
