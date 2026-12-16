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

"""Cursive base exception handling"""

from cursive.i18n import _


class CursiveException(Exception):
    """Base Cursive Exception

    To correctly use this class, inherit from it and define
    a 'msg_fmt' property. That msg_fmt will get printf'd
    with the keyword arguments provided to the constructor.
    """

    msg_fmt = _("An unknown exception occurred.")
    safe = False

    def __init__(self, message: str | None = None, **kwargs: object) -> None:
        self.kwargs = kwargs

        if not message:
            try:
                message = self.msg_fmt % kwargs

            except Exception:
                # at least get the core message out if something happened
                message = self.msg_fmt

        self.message = message
        super().__init__(message)

    def format_message(self) -> str:
        # NOTE(tkajinam): This is redundant, but is required to make it
        # compatible with the handling of remote exceptions in nova.
        # This handling should be migrated to nova at some point.
        assert isinstance(self.args[0], str)
        return self.args[0]


class SignatureVerificationError(CursiveException):
    msg_fmt = _("Signature verification for the image failed: %(reason)s.")
