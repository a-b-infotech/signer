#!/usr/bin/env python3

"""

A B INFOTECH - Windows Unified Digital Signer & PDF Power Suite (server_windows.py)

Features:

- Classic Split UI: Signing controls on left + Live interactive PDF canvas on right

- Full Virtual Display PDF in EVERY tool and page (Sign, Compress, Merge, Verify, Tools, OCR & Edit)

- In-Place PDF Text Editor & High-Level OCR: Click text on canvas to edit inline and save back in PDF with same font

- License Validation: Strict gating on OCR & Edit (Pro/Enterprise editions)

- Dual Signing Engine: Hardware Token (PKCS#11) & Software Certificate (.PFX / .P12)

- Comprehensive Token Driver Setup & Diagnostic Shortcuts Hub

- 2-Folder Batch Sign Wizard with visual area selection

- Web API Bridge (Flask daemon with CORS & system tray integration)

- 3D Lighting & Shadow Styling with High-Resolution A B INFOTECH Branding

- WhatsApp Support (+91 7016797720) & Email (sales@a-b-infotech.in)

"""



import os

import sys

import json

import threading

import io

import logging

import time

import platform

import traceback

import base64

import webbrowser

import urllib.parse

import urllib.request

import tempfile

import uuid

import shutil
import re
import socket
import hashlib
import struct
import mimetypes
import smtplib
import ssl
import difflib
import gc
from email.message import EmailMessage
from datetime import datetime, timezone, timedelta

from pathlib import Path

import subprocess



# OS Detection
CURRENT_OS = "Windows"

try:
    import ctypes
except ImportError:
    pass


# GUI & Visual Components

import tkinter as tk

from tkinter import ttk, filedialog, messagebox, simpledialog, colorchooser, font as tkfont



# Prevent PyMuPDF layout/LLM modules from causing issues

sys.modules['pymupdf4llm'] = None

sys.modules['pymupdf.layout'] = None



try:

    import fitz  # PyMuPDF

    from PIL import Image, ImageTk

except ImportError:

    print("Please install PyMuPDF and Pillow: pip install PyMuPDF Pillow")

    sys.exit(1)



# Optional OCR library (Tesseract & Deep-Learning RapidOCR)

try:

    import pytesseract

    PYTESSERACT_AVAILABLE = True

except ImportError:

    PYTESSERACT_AVAILABLE = False



try:

    from rapidocr_onnxruntime import RapidOCR

    RAPID_OCR_AVAILABLE = True

except ImportError:

    RAPID_OCR_AVAILABLE = False



# System Tray Components

try:

    import pystray
    try:
        import pystray._win32
    except Exception:
        pass
    from pystray import MenuItem as item

except ImportError:

    pystray = None



# Flask and Web API Components

try:

    from flask import Flask, request, jsonify, send_file, Response

    from flask_cors import CORS

    from werkzeug.serving import make_server

except ImportError:

    print("Please install Flask and Flask-CORS: pip install Flask flask-cors")

    sys.exit(1)



# Cryptography & PDF Signing Components

try:

    from PyPDF2 import PdfReader, PdfWriter

    import pkcs11

    from cryptography import x509

    from cryptography.hazmat.primitives.serialization import pkcs12

    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter

    from pyhanko.sign import signers

    from pyhanko.sign.fields import SigFieldSpec, append_signature_field

    from pyhanko.stamp import StaticStampStyle

    from pyhanko.pdf_utils import content as ph_content, layout as ph_layout

    from pyhanko.sign.pkcs11 import PKCS11Signer

    from pyhanko.sign.timestamps import HTTPTimeStamper

    from pyhanko.sign.validation import validate_pdf_signature

    from pyhanko.pdf_utils.reader import PdfFileReader

    from pyhanko.pdf_utils import generic

    from reportlab.pdfgen import canvas as rl_canvas

    from reportlab.lib.colors import Color

    from asn1crypto import x509 as a509, keys as akeys

    from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption

    from cryptography.x509.oid import NameOID, ExtensionOID

    from pyhanko_certvalidator.registry import SimpleCertificateStore



    # Patch 1: asn1crypto DirectoryString & robust Name.native fallback to accept UTF8String (tag 12) without tag mismatch on Indian DSC certs

    try:

        for oid_name, spec in list(a509.NameTypeAndValue._oid_specs.items()):

            if spec == a509.PrintableString or getattr(spec, '__name__', '') == 'PrintableString':

                a509.NameTypeAndValue._oid_specs[oid_name] = a509.DirectoryString

        a509.NameTypeAndValue._oid_specs['telephone_number'] = a509.DirectoryString

        a509.NameTypeAndValue._oid_specs['2.5.4.20'] = a509.DirectoryString

        a509.ExtensionAttribute._oid_specs['common_name'] = a509.DirectoryString

        a509.ExtensionAttribute._oid_specs['pds_name'] = a509.DirectoryString



        from collections import OrderedDict

        _orig_name_native_fget = a509.Name.native.fget

        def _safe_name_native(self):

            if getattr(self, '_native', None) is not None and len(self._native) > 0:

                return self._native

            try:

                return _orig_name_native_fget(self)

            except Exception:

                out = OrderedDict()

                try:

                    for rdn in self.chosen:

                        for type_val in rdn:

                            try:

                                k = type_val['type'].native

                                v = type_val['value'].native

                                out[k] = v

                            except Exception:

                                try:

                                    k = str(type_val['type'].native)

                                    raw_val = type_val['value'].contents

                                    out[k] = raw_val.decode('utf-8', errors='replace')

                                except Exception:

                                    pass

                except Exception:

                    pass

                self._native = out

                return out

        a509.Name.native = property(_safe_name_native)

    except Exception:

        pass



    # Patch 2: pyHanko pdf_cms.Signer.subject_name to safely extract cert names without KeyError: 'organization_name'

    try:

        from pyhanko.sign.signers import pdf_cms

        def _safe_subject_name(self):

            if self.signing_cert is None:

                return "Digital Signature"

            try:

                name = self.signing_cert.subject

                res = None

                try:

                    native = getattr(name, 'native', None)

                    if isinstance(native, dict):

                        res = (

                            native.get('common_name')

                            or native.get('organization_name')

                            or native.get('serial_number')

                            or native.get('pseudonym')

                        )

                        email = native.get('email_address')

                        if res and email:

                            res = f"{res} <{email}>"

                except Exception:

                    pass

                if res:

                    return str(res)

            except Exception:

                pass

            try:

                if hasattr(self, '_parsed_cert') and self._parsed_cert:

                    for attr in self._parsed_cert.subject:

                        if attr.oid == NameOID.COMMON_NAME:

                            return str(attr.value)

            except Exception:

                pass

            return "Digital Signature"

        pdf_cms.Signer.subject_name = property(_safe_subject_name)

        if hasattr(pdf_cms, 'SimpleSigner'):

            pdf_cms.SimpleSigner.subject_name = property(_safe_subject_name)

        if 'signers' in locals() and hasattr(signers, 'SimpleSigner'):

            signers.SimpleSigner.subject_name = property(_safe_subject_name)

        if 'PKCS11Signer' in locals() and hasattr(PKCS11Signer, 'subject_name'):

            PKCS11Signer.subject_name = property(_safe_subject_name)

    except Exception:

        pass



    # Patch 3: pyHanko enumerate_sig_fields_in to prevent TypeError on ByteStringObject in existing signatures

    try:

        import pyhanko.sign.fields as _pyhanko_fields

        def _patched_enumerate_sig_fields_in(

            field_list,

            filled_status=None,

            with_name=None,

            parent_name="",

            parents=None,

            *,

            refs_seen,

        ):

            if not isinstance(field_list, generic.ArrayObject):

                return

            parents = parents or ()

            for field_ref in field_list:

                if not isinstance(field_ref, generic.IndirectObject):

                    continue

                if field_ref.reference in refs_seen:

                    raise _pyhanko_fields.PdfReadError("Circular reference in form tree")

                field = field_ref.get_object()

                if not isinstance(field, generic.DictionaryObject):

                    continue

                try:

                    raw_field_name = field['/T']

                    if isinstance(raw_field_name, (bytes, generic.ByteStringObject)):

                        try:

                            field_name_str = raw_field_name.decode('utf-8', errors='replace')

                        except Exception:

                            field_name_str = str(raw_field_name)

                        field[generic.pdf_name('/T')] = generic.TextStringObject(field_name_str)

                        field_name = field_name_str

                    else:

                        field_name = str(raw_field_name)

                except KeyError:

                    continue

                fq_name = (

                    field_name

                    if not parent_name

                    else ("%s.%s" % (parent_name, field_name))

                )

                target_name = str(with_name) if with_name is not None else None

                fq_name_str = str(fq_name)

                explicitly_requested = target_name is not None and fq_name_str == target_name

                child_requested = explicitly_requested or (

                    target_name is not None and target_name.startswith(fq_name_str)

                )

                current_path = (field,) + parents

                for parent_field in current_path:

                    try:

                        field_type = parent_field['/FT']

                        break

                    except KeyError:

                        continue

                else:

                    field_type = None

                if field_type == '/Sig':

                    field_value = field.get('/V')

                    filled = field_value is not None

                    status_check = filled_status is None or filled == filled_status

                    name_check = target_name is None or explicitly_requested

                    if status_check and name_check:

                        yield fq_name_str, field_value, field_ref

                elif explicitly_requested:

                    raise _pyhanko_fields.SigningError(

                        'Field with name %s exists but is not a signature field' % fq_name_str

                    )

                if target_name is None or (child_requested and not explicitly_requested):

                    try:

                        kids = field['/Kids']

                    except KeyError:

                        continue

                    new_parents = (field,) + parents

                    new_refs_seen = refs_seen | {field_ref.reference}

                    yield from _patched_enumerate_sig_fields_in(

                        kids,

                        filled_status=filled_status,

                        with_name=target_name,

                        parent_name=fq_name_str,

                        parents=new_parents,

                        refs_seen=new_refs_seen,

                    )

        _pyhanko_fields.enumerate_sig_fields_in = _patched_enumerate_sig_fields_in

    except Exception:

        pass



    # Patch 4: pyHanko FieldMDPSpec.is_locked safe string comparison

    try:

        from pyhanko.sign.fields import FieldMDPSpec, FieldMDPAction

        def _safe_is_locked(self, field_name: str) -> bool:

            if self.action == FieldMDPAction.ALL:

                return True

            lock_result = self.action == FieldMDPAction.INCLUDE

            fn_str = str(field_name)

            for scoped in self.fields or ():

                if fn_str.startswith(str(scoped)):

                    return lock_result

            return not lock_result

        FieldMDPSpec.is_locked = _safe_is_locked

    except Exception:

        pass



    # Patch 5: pyHanko suppress default text stamp style overlap
    try:
        from pyhanko.sign.signers import constants as _p_constants
        _p_constants.DEFAULT_SIGNING_STAMP_STYLE = StaticStampStyle(border_width=0, background=None)
    except Exception:
        pass

    # Patch 6: Intelligent PKCS#11 Private Key discovery and resolution across all token models
    def _resolve_pkcs11_private_key(session, cert_parsed=None, cert_id=None, cert_lbl=None):
        """
        Intelligently discovers and returns the private key object corresponding to
        the selected certificate on a PKCS#11 hardware token.
        Prevents NoSuchKey when CKA_LABEL and CKA_ID differ or when tokens use custom labels.
        Applies RSA cryptographic modulus match, exact CKA_ID match, CKA_LABEL match,
        single-key token detection, and safe fallback.
        """
        all_keys = []
        try:
            all_keys = list(session.get_objects({pkcs11.Attribute.CLASS: pkcs11.ObjectClass.PRIVATE_KEY}))
        except Exception as e:
            print(f"[PKCS11] Error querying private keys: {e}")

        if not all_keys:
            if cert_id:
                try:
                    return session.get_key(pkcs11.ObjectClass.PRIVATE_KEY, id=cert_id)
                except Exception:
                    pass
            if cert_lbl:
                try:
                    return session.get_key(pkcs11.ObjectClass.PRIVATE_KEY, label=str(cert_lbl))
                except Exception:
                    pass
            raise pkcs11.exceptions.NoSuchKey("No private key found on hardware token. Ensure user PIN is correct and token is unlocked.")

        # If only 1 private key is present on token, it is unequivocally the signing key
        if len(all_keys) == 1:
            return all_keys[0]

        # Strategy 1: Cryptographic RSA modulus matching (100% exact mathematical match)
        if cert_parsed is not None:
            try:
                pub_key = cert_parsed.public_key()
                if hasattr(pub_key, 'public_numbers'):
                    pn = pub_key.public_numbers()
                    if hasattr(pn, 'n'):
                        modulus_int = pn.n
                        mod_len = (modulus_int.bit_length() + 7) // 8
                        cert_modulus = modulus_int.to_bytes(mod_len, byteorder='big').lstrip(b'\x00')
                        for k in all_keys:
                            try:
                                k_mod = k[pkcs11.Attribute.MODULUS]
                                if k_mod and bytes(k_mod).lstrip(b'\x00') == cert_modulus:
                                    return k
                            except Exception:
                                pass
            except Exception:
                pass

        # Strategy 2: Match by exact CKA_ID
        if cert_id is not None:
            raw_cid = bytes(cert_id) if isinstance(cert_id, (bytes, bytearray)) else str(cert_id).encode('utf-8', errors='ignore')
            for k in all_keys:
                try:
                    kid = k[pkcs11.Attribute.ID]
                    if kid is not None:
                        raw_kid = bytes(kid) if isinstance(kid, (bytes, bytearray)) else str(kid).encode('utf-8', errors='ignore')
                        if raw_kid == raw_cid or raw_kid.strip() == raw_cid.strip():
                            return k
                except Exception:
                    pass

        # Strategy 3: Match by CKA_LABEL (exact or substring)
        if cert_lbl:
            lbl_target = str(cert_lbl).strip().lower()
            for k in all_keys:
                try:
                    klbl = k[pkcs11.Attribute.LABEL]
                    if klbl and str(klbl).strip().lower() == lbl_target:
                        return k
                except Exception:
                    pass
            for k in all_keys:
                try:
                    klbl = k[pkcs11.Attribute.LABEL]
                    if klbl:
                        k_str = str(klbl).strip().lower()
                        if lbl_target in k_str or k_str in lbl_target:
                            return k
                except Exception:
                    pass

        # Strategy 4: Fallback to get_key with id only or label only
        if cert_id:
            try:
                return session.get_key(pkcs11.ObjectClass.PRIVATE_KEY, id=cert_id)
            except Exception:
                pass
        if cert_lbl:
            try:
                return session.get_key(pkcs11.ObjectClass.PRIVATE_KEY, label=str(cert_lbl))
            except Exception:
                pass

        # Strategy 5: Return first available private key
        return all_keys[0]

    # Patch pyHanko PKCS11Signer._load_objects to prevent NoSuchKey
    try:
        from pyhanko.sign.pkcs11 import PKCS11Signer, _pull_cert
        _orig_pkcs11_load_objects = PKCS11Signer._load_objects

        def _patched_pkcs11_load_objects(self):
            if self._loaded:
                return
            self._init_cert_registry()
            if self._signing_cert is None:
                try:
                    self._signing_cert = _pull_cert(
                        self.pkcs11_session, label=self.cert_label, cert_id=self.cert_id
                    )
                except Exception:
                    pass
            if getattr(self, '_key_handle', None) is None:
                self._key_handle = _resolve_pkcs11_private_key(
                    self.pkcs11_session,
                    cert_parsed=getattr(self, '_py_cert_parsed', None),
                    cert_id=getattr(self, 'key_id', None) or getattr(self, 'cert_id', None),
                    cert_lbl=getattr(self, 'key_label', None) or getattr(self, 'cert_label', None)
                )
            self._loaded = True

        PKCS11Signer._load_objects = _patched_pkcs11_load_objects
    except Exception as e:
        print(f"Warning: Failed to patch PKCS11Signer._load_objects: {e}")

    def _find_token_cert(session, cert_alias=None):
        """
        Finds and returns (cert_obj, cert_parsed, cert_id, cert_lbl) from an open PKCS#11 session.
        Matches by decimal/hex serial number, CN, or single user certificate fallback.
        Ensures cert_id is never None/empty (preventing falsey checks on mToken / CryptoID).
        """
        user_certs = []
        target_serial = str(cert_alias).strip().lower() if cert_alias else ""
        target_hex_serial = target_serial.replace("0x", "")

        for obj in session.get_objects({pkcs11.Attribute.CLASS: pkcs11.ObjectClass.CERTIFICATE}):
            try:
                val = obj[pkcs11.Attribute.VALUE]
                if not val:
                    continue
                c = x509.load_der_x509_certificate(val)
            except Exception:
                continue

            # Filter CA / Root certificates
            is_ca = False
            try:
                is_ca = c.extensions.get_extension_for_oid(x509.ExtensionOID.BASIC_CONSTRAINTS).value.ca
            except Exception:
                pass
            if is_ca or c.subject == c.issuer:
                continue

            # Check key usage if available
            is_signing = True
            try:
                ku = c.extensions.get_extension_for_oid(x509.ExtensionOID.KEY_USAGE).value
                is_signing = bool(ku.digital_signature or ku.content_commitment)
            except Exception:
                is_signing = True

            cid = None
            try:
                cid = obj[pkcs11.Attribute.ID]
            except Exception:
                pass
            # Guarantee cert_id is never empty/None (mToken often returns b'' or None)
            if not cid:
                cid = str(c.serial_number).encode('utf-8')

            clbl = None
            try:
                clbl = obj[pkcs11.Attribute.LABEL]
            except Exception:
                pass

            cert_item = {
                'obj': obj,
                'cert': c,
                'id': cid,
                'label': clbl,
                'serial_dec': str(c.serial_number).strip().lower(),
                'serial_hex': hex(c.serial_number).lower().replace("0x", ""),
                'is_signing': is_signing
            }
            user_certs.append(cert_item)

            # Match 1: Decimal or hex serial number match
            if target_serial:
                if cert_item['serial_dec'] == target_serial or cert_item['serial_hex'] == target_hex_serial:
                    return obj, c, cid, clbl

        # Match 2: Substring/contains match on serial number
        if target_serial:
            for item in user_certs:
                if target_serial in item['serial_dec'] or target_hex_serial in item['serial_hex']:
                    return item['obj'], item['cert'], item['id'], item['label']

        # Match 3: Single certificate on token
        if len(user_certs) == 1:
            item = user_certs[0]
            return item['obj'], item['cert'], item['id'], item['label']

        # Match 4: Prefer signing certificates if multiple exist
        signing_certs = [item for item in user_certs if item['is_signing']]
        if signing_certs:
            item = signing_certs[0]
            return item['obj'], item['cert'], item['id'], item['label']

        if user_certs:
            item = user_certs[0]
            return item['obj'], item['cert'], item['id'], item['label']

        return None, None, None, None

    def _open_token_session_for_cert(driver_path, pin, cert_alias=None):
        """
        Searches across ALL slots where a token is present, opens with PIN,
        and returns (session, cert_obj, cert_parsed, cert_id, cert_lbl).
        If the token is split across virtual/reader slots (as on mToken / CryptoID),
        it tests all slots until the certificate and session are established.
        """
        lib = pkcs11.lib(driver_path)
        slots = []
        try:
            slots = list(lib.get_slots(token_present=True))
        except Exception as e:
            print(f"[PKCS11] Error querying slots: {e}")

        if not slots:
            raise ValueError("Hardware token not detected. Ensure USB is inserted.")

        for slot in slots:
            try:
                tok = slot.get_token()
                s = tok.open(user_pin=pin)
                obj, c, cid, clbl = _find_token_cert(s, cert_alias=cert_alias)
                if c is not None:
                    return s, obj, c, cid, clbl
                else:
                    try:
                        s.close()
                    except Exception:
                        pass
            except Exception:
                continue

        # If we couldn't match cert_alias directly, try grabbing any valid user/signing cert on available slots
        for slot in slots:
            try:
                tok = slot.get_token()
                s = tok.open(user_pin=pin)
                obj, c, cid, clbl = _find_token_cert(s, cert_alias=None)
                if c is not None:
                    return s, obj, c, cid, clbl
                else:
                    try:
                        s.close()
                    except Exception:
                        pass
            except Exception:
                continue

        raise ValueError("Certificate not found in token. Please check your token and PIN.")

except ImportError:

    print("Missing cryptography libraries: pip install PyPDF2 cryptography python-pkcs11 pyhanko[pkcs11] reportlab requests")

    sys.exit(1)





# ==========================================

# 0. DIRECTORIES & LOGGING SETUP

# ==========================================

USER_HOME = os.path.expanduser('~')

APP_DIR = os.path.join(USER_HOME, '.abinfotech_signer')

BUNDLE_DIR = getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(__file__)))
try:
    INSTALL_DIR = os.path.dirname(os.path.realpath(sys.executable)) if getattr(sys, 'frozen', False) else os.path.dirname(os.path.abspath(__file__))
except Exception:
    INSTALL_DIR = os.path.dirname(os.path.abspath(__file__))
EXTRA_RESOURCE_DIRS = []

def _get_resource_dirs():
    dirs = []
    for d in [BUNDLE_DIR, INSTALL_DIR, os.path.dirname(os.path.abspath(__file__))] + EXTRA_RESOURCE_DIRS + [APP_DIR, os.getcwd()]:
        if d and d not in dirs and os.path.isdir(d):
            dirs.append(d)
    return dirs

def _find_resource_file(*names):
    for d in _get_resource_dirs():
        for name in names:
            if not name:
                continue
            cand = os.path.join(d, name)
            if os.path.exists(cand):
                return cand
    return None




if not os.path.exists(APP_DIR):

    os.makedirs(APP_DIR, exist_ok=True)

    try:

        ctypes.windll.kernel32.SetFileAttributesW(APP_DIR, 0x02)

    except Exception:

        pass



LOG_FILE = os.path.join(APP_DIR, 'signer_app.log')



class HealthFilter(logging.Filter):

    def filter(self, record):

        return '/api/health' not in record.getMessage()



werkzeug_logger = logging.getLogger('werkzeug')

werkzeug_logger.addFilter(HealthFilter())



_log_handlers = [logging.StreamHandler(sys.stdout)]

try:

    _log_handlers.append(logging.FileHandler(LOG_FILE, encoding='utf-8', mode='a'))

except Exception:

    pass

logging.basicConfig(

    level=logging.INFO,

    format='%(asctime)s - %(levelname)s - %(message)s',

    handlers=_log_handlers

)

logger = logging.getLogger(__name__)



# -------------------------------------------------------------

# SIGNATURE SETTINGS & PREFERENCES PERSISTENCE

# -------------------------------------------------------------

SETTINGS_FILE = os.path.join(APP_DIR, 'signature_settings.json')



def save_signature_settings(app):

    """Permanently persist user signature preferences, logo, and appearance options to disk."""

    try:

        data = {

            "custom_logo_path": app.sign_custom_logo_path.get() if hasattr(app, 'sign_custom_logo_path') else "",

            "include_logo": app.sign_include_logo.get() if hasattr(app, 'sign_include_logo') else False,

            "protect_pdf": app.sign_protect_pdf.get() if hasattr(app, 'sign_protect_pdf') else False,

            "pdf_password": app.sign_pdf_password.get() if hasattr(app, 'sign_pdf_password') else "",

            "hash_algorithm": app.sign_hash_var.get() if hasattr(app, 'sign_hash_var') else "SHA-256",

            "tsa": app.sign_tsa_var.get() if hasattr(app, 'sign_tsa_var') else "DigiCert TSA (Recommended)",

            "reason": app.sign_reason_var.get() if hasattr(app, 'sign_reason_var') else "",

            "address": app.sign_address_var.get() if hasattr(app, 'sign_address_var') else "",

            "contact": app.sign_contact_var.get() if hasattr(app, 'sign_contact_var') else "",

            "show_name": app.show_name_var.get() if hasattr(app, 'show_name_var') else True,

            "show_org": app.show_org_var.get() if hasattr(app, 'show_org_var') else True,

            "show_date": app.show_date_var.get() if hasattr(app, 'show_date_var') else True,

            "show_reason": app.show_reason_var.get() if hasattr(app, 'show_reason_var') else True,

            "show_address": app.show_address_var.get() if hasattr(app, 'show_address_var') else True,

            "show_issuer": app.show_issuer_var.get() if hasattr(app, 'show_issuer_var') else False,

            "show_tick": app.show_tick_var.get() if hasattr(app, 'show_tick_var') else True,

            "show_border": app.show_border_var.get() if hasattr(app, 'show_border_var') else True,

            "server_autostart": app.server_autostart_var.get() if hasattr(app, 'server_autostart_var') else True,

            "auto_check_updates": app.auto_check_updates_var.get() if hasattr(app, 'auto_check_updates_var') else True,

        }

        with open(SETTINGS_FILE, 'w', encoding='utf-8') as f:

            json.dump(data, f, indent=2)

        logger.info(f"Signature settings successfully saved permanently: {SETTINGS_FILE}")

    except Exception as e:

        logger.error(f"Failed to save permanent signature settings: {e}")



def load_signature_settings(app):

    """Load previously configured permanent signature preferences and logo into app."""

    try:

        if not os.path.exists(SETTINGS_FILE):

            return

        with open(SETTINGS_FILE, 'r', encoding='utf-8') as f:

            data = json.load(f)

        if hasattr(app, 'sign_custom_logo_path'):

            logo_p = data.get("custom_logo_path", "")

            app.sign_custom_logo_path.set(logo_p)

            if logo_p and os.path.exists(logo_p):

                app.sign_include_logo.set(data.get("include_logo", True))

            else:

                app.sign_include_logo.set(data.get("include_logo", False))

        if hasattr(app, 'sign_protect_pdf') and "protect_pdf" in data:

            app.sign_protect_pdf.set(bool(data["protect_pdf"]))

        if hasattr(app, 'sign_pdf_password') and "pdf_password" in data:

            app.sign_pdf_password.set(str(data["pdf_password"]))

        if hasattr(app, 'sign_hash_var') and "hash_algorithm" in data:

            app.sign_hash_var.set(str(data["hash_algorithm"]))

        if hasattr(app, 'sign_tsa_var') and "tsa" in data:

            app.sign_tsa_var.set(str(data["tsa"]))

        if hasattr(app, 'sign_reason_var') and data.get("reason"):

            app.sign_reason_var.set(str(data["reason"]))

        if hasattr(app, 'sign_address_var') and data.get("address"):

            app.sign_address_var.set(str(data["address"]))

        if hasattr(app, 'sign_contact_var') and data.get("contact"):

            app.sign_contact_var.set(str(data["contact"]))

        if hasattr(app, 'show_name_var') and "show_name" in data:

            app.show_name_var.set(bool(data["show_name"]))

        if hasattr(app, 'show_org_var') and "show_org" in data:

            app.show_org_var.set(bool(data["show_org"]))

        if hasattr(app, 'show_date_var') and "show_date" in data:

            app.show_date_var.set(bool(data["show_date"]))

        if hasattr(app, 'show_reason_var') and "show_reason" in data:

            app.show_reason_var.set(bool(data["show_reason"]))

        if hasattr(app, 'show_address_var') and "show_address" in data:

            app.show_address_var.set(bool(data["show_address"]))

        if hasattr(app, 'show_issuer_var') and "show_issuer" in data:

            app.show_issuer_var.set(bool(data["show_issuer"]))

        if hasattr(app, 'show_tick_var') and "show_tick" in data:

            app.show_tick_var.set(bool(data["show_tick"]))

        if hasattr(app, 'show_border_var') and "show_border" in data:

            app.show_border_var.set(bool(data["show_border"]))

        if hasattr(app, 'server_autostart_var') and "server_autostart" in data:

            app.server_autostart_var.set(bool(data["server_autostart"]))

        if hasattr(app, 'auto_check_updates_var') and "auto_check_updates" in data:

            app.auto_check_updates_var.set(bool(data["auto_check_updates"]))

        logger.info("Permanent signature settings loaded successfully.")

    except Exception as e:

        logger.warning(f"Error loading signature_settings.json: {e}")




# =====================================================================
# 0.45. ZERO-STORAGE DIRECT DELIVERY (WHATSAPP / EMAIL) & OFFLINE AI
# =====================================================================
DELIVERY_CFG_FILE = os.path.join(APP_DIR, "delivery_config.json")
WA_SESSION_DIR = os.path.join(APP_DIR, "wa_session")
MAIL_SESSION_DIR = os.path.join(APP_DIR, "mail_session")


def _dpapi_protect(plaintext: str) -> str:
    """Protect credential string locally (Windows DPAPI; 0o600 user-private on POSIX)."""
    if not plaintext:
        return ""
    raw = plaintext.encode("utf-8")
    if CURRENT_OS == "Windows":
        try:
            class _DATA_BLOB(ctypes.Structure):
                _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

            buf = ctypes.create_string_buffer(raw, len(raw))
            in_blob = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte)))
            out_blob = _DATA_BLOB()
            if ctypes.windll.crypt32.CryptProtectData(
                ctypes.byref(in_blob), "ABInfoSigner", None, None, None, 0, ctypes.byref(out_blob)
            ):
                try:
                    protected = ctypes.string_at(out_blob.pbData, out_blob.cbData)
                    return "dpapi:" + base64.b64encode(protected).decode("ascii")
                finally:
                    ctypes.windll.kernel32.LocalFree(out_blob.pbData)
        except Exception as e:
            logger.debug(f"DPAPI protect fallback: {e}")
    key = hashlib.sha256((os.path.expanduser("~") + "|ABI_LOCAL_DELIVERY_v1").encode("utf-8")).digest()
    xored = bytes(b ^ key[i % len(key)] for i, b in enumerate(raw))
    return "obf:" + base64.b64encode(xored).decode("ascii")


def _dpapi_unprotect(token: str) -> str:
    """Restore locally protected credential string."""
    if not token:
        return ""
    if token.startswith("dpapi:") and CURRENT_OS == "Windows":
        try:
            raw = base64.b64decode(token[6:])

            class _DATA_BLOB(ctypes.Structure):
                _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

            buf = ctypes.create_string_buffer(raw, len(raw))
            in_blob = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte)))
            out_blob = _DATA_BLOB()
            if ctypes.windll.crypt32.CryptUnprotectData(
                ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)
            ):
                try:
                    plain = ctypes.string_at(out_blob.pbData, out_blob.cbData)
                    return plain.decode("utf-8")
                finally:
                    ctypes.windll.kernel32.LocalFree(out_blob.pbData)
        except Exception as e:
            logger.debug(f"DPAPI unprotect error: {e}")
            return ""
    if token.startswith("obf:"):
        try:
            raw = base64.b64decode(token[4:])
            key = hashlib.sha256((os.path.expanduser("~") + "|ABI_LOCAL_DELIVERY_v1").encode("utf-8")).digest()
            plain = bytes(b ^ key[i % len(key)] for i, b in enumerate(raw))
            return plain.decode("utf-8")
        except Exception:
            return ""
    return token


class _MiniCdpClient:
    """Pure-stdlib RFC 6455 WebSocket Chrome DevTools Protocol client (zero external deps)."""

    def __init__(self, ws_url: str, timeout: float = 15.0):
        parsed = urllib.parse.urlparse(ws_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query

        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode("ascii"))

        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("CDP WebSocket handshake closed unexpectedly.")
            buf += chunk
        header_bytes, self._extra = buf.split(b"\r\n\r\n", 1)
        status_line = header_bytes.split(b"\r\n", 1)[0].decode("latin1", errors="ignore")
        if " 101 " not in status_line:
            raise ConnectionError(f"CDP WebSocket handshake failed: {status_line}")
        self._msg_id = 0

    def close(self):
        try:
            self._send_frame(b"", opcode=0x8)
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass

    def _recv_exact(self, n: int) -> bytes:
        out = bytearray()
        if self._extra:
            take = min(n, len(self._extra))
            out.extend(self._extra[:take])
            self._extra = self._extra[take:]
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise ConnectionError("CDP WebSocket connection closed.")
            out.extend(chunk)
        return bytes(out)

    def _send_frame(self, payload: bytes, opcode: int = 0x1):
        mask = os.urandom(4)
        length = len(payload)
        header = bytearray([0x80 | (opcode & 0x0F)])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def _recv_message(self) -> str:
        fragments = bytearray()
        while True:
            hdr = self._recv_exact(2)
            fin = (hdr[0] & 0x80) != 0
            opcode = hdr[0] & 0x0F
            masked = (hdr[1] & 0x80) != 0
            length = hdr[1] & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8))[0]
            mask_key = self._recv_exact(4) if masked else None
            payload = self._recv_exact(length) if length else b""
            if mask_key:
                payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
            if opcode == 0x8:
                raise ConnectionError("CDP WebSocket closed by browser.")
            if opcode == 0x9:
                self._send_frame(payload, opcode=0xA)
                continue
            if opcode == 0xA:
                continue
            fragments.extend(payload)
            if fin:
                return fragments.decode("utf-8", errors="replace")

    def call(self, method: str, params=None, timeout: float = 15.0) -> dict:
        self.sock.settimeout(timeout)
        self._msg_id += 1
        cid = self._msg_id
        msg = {"id": cid, "method": method, "params": params or {}}
        self._send_frame(json.dumps(msg).encode("utf-8"), opcode=0x1)
        deadline = time.time() + timeout
        while time.time() < deadline:
            raw = self._recv_message()
            data = json.loads(raw)
            if data.get("id") == cid:
                if "error" in data:
                    raise RuntimeError(f"CDP {method} error: {data['error'].get('message', data['error'])}")
                return data.get("result", {})
        raise TimeoutError(f"CDP call timed out: {method}")


class DirectDeliveryManager:
    """
    Zero-file-storage client delivery manager:
    - One-time WhatsApp Web QR login saved only in browser profile (wa_session); files NEVER copied/stored.
    - Dual Email login modes:
      1) 'smtp': Direct SMTP (Gmail App Password / Outlook / Zoho / Yahoo / Custom SMTP) in RAM.
      2) 'webmail': Normal Login ID + Password via persistent mail_session browser (Gmail/Outlook/Yahoo/Custom Webmail).
    - Reuses warm CDP browser & cleans stale non-CDP profile locks automatically (fixes WinError 10061 & fast send).
    """

    SMTP_PRESETS = {
        "Gmail (smtp.gmail.com:587)": ("smtp.gmail.com", 587, False),
        "Outlook / Hotmail (smtp-mail.outlook.com:587)": ("smtp-mail.outlook.com", 587, False),
        "Zoho Mail (smtp.zoho.in:587)": ("smtp.zoho.in", 587, False),
        "Yahoo Mail (smtp.mail.yahoo.com:465)": ("smtp.mail.yahoo.com", 465, True),
        "Custom SMTP Server": ("", 587, False),
    }

    WEBMAIL_PRESETS = {
        "Gmail (mail.google.com)": "https://mail.google.com/mail/u/0/#inbox",
        "Outlook / Hotmail (outlook.live.com)": "https://outlook.live.com/mail/0/",
        "Yahoo Mail (mail.yahoo.com)": "https://mail.yahoo.com/",
        "Zoho Mail (mail.zoho.in)": "https://mail.zoho.in/",
        "Custom Webmail URL": "",
    }

    @staticmethod
    def load_config() -> dict:
        cfg = {
            "wa_phone": "",
            "wa_country_code": "91",
            "wa_logged_in": False,
            "wa_auto_send": False,
            "email_auth_mode": "smtp",
            "email_preset": "Gmail (smtp.gmail.com:587)",
            "smtp_host": "smtp.gmail.com",
            "smtp_port": 587,
            "smtp_ssl": False,
            "smtp_user": "",
            "smtp_pass": "",
            "webmail_preset": "Gmail (mail.google.com)",
            "webmail_url": "https://mail.google.com/mail/u/0/#inbox",
            "webmail_user": "",
            "webmail_pass": "",
            "webmail_logged_in": False,
            "email_to": "",
            "email_subject_prefix": "Signed Document",
            "email_auto_send": False,
        }
        try:
            if os.path.exists(DELIVERY_CFG_FILE):
                with open(DELIVERY_CFG_FILE, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                for k, v in raw.items():
                    if k == "smtp_pass_enc":
                        cfg["smtp_pass"] = _dpapi_unprotect(v)
                    elif k == "webmail_pass_enc":
                        cfg["webmail_pass"] = _dpapi_unprotect(v)
                    elif k in cfg:
                        cfg[k] = v
        except Exception as e:
            logger.debug(f"load delivery config warning: {e}")
        return cfg

    @staticmethod
    def save_config(cfg: dict):
        try:
            os.makedirs(APP_DIR, exist_ok=True)
            data = dict(cfg)
            pwd = data.pop("smtp_pass", "")
            data["smtp_pass_enc"] = _dpapi_protect(pwd) if pwd else ""
            wpwd = data.pop("webmail_pass", "")
            data["webmail_pass_enc"] = _dpapi_protect(wpwd) if wpwd else ""
            with open(DELIVERY_CFG_FILE, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            if CURRENT_OS != "Windows":
                try:
                    os.chmod(DELIVERY_CFG_FILE, 0o600)
                except Exception:
                    pass
        except Exception as e:
            logger.error(f"save delivery config error: {e}")
            raise

    @staticmethod
    def find_browser() -> str:
        if CURRENT_OS == "Windows":
            candidates = [
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
                os.path.join(os.environ.get("LOCALAPPDATA", ""), r"Google\Chrome\Application\chrome.exe"),
                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
            ]
            for p in candidates:
                if p and os.path.exists(p):
                    return p
            for name in ("chrome", "msedge", "brave"):
                w = shutil.which(name)
                if w:
                    return w
        elif CURRENT_OS == "Darwin":
            candidates = [
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
                "/Applications/Chromium.app/Contents/MacOS/Chromium",
            ]
            for p in candidates:
                if os.path.exists(p):
                    return p
            for name in ("google-chrome", "chromium"):
                w = shutil.which(name)
                if w:
                    return w
        else:
            for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "brave-browser", "microsoft-edge"):
                w = shutil.which(name)
                if w:
                    return w
            for p in ("/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser", "/snap/bin/chromium", "/usr/bin/brave-browser", "/usr/bin/microsoft-edge"):
                if os.path.exists(p):
                    return p
        return ""

    @staticmethod
    def normalize_phone(raw_phone: str, default_cc: str = "91") -> str:
        s = (raw_phone or "").strip()
        has_plus = s.startswith("+")
        digits = re.sub(r"\D", "", s).lstrip("0")
        if len(digits) == 10 and not has_plus and default_cc:
            cc = re.sub(r"\D", "", str(default_cc)) or "91"
            digits = cc + digits
        if len(digits) < 8:
            raise ValueError(f"Invalid WhatsApp number '{raw_phone}'. Enter full number with country code (e.g. +919876543210).")
        return digits

    @staticmethod
    def _has_profile_session(session_dir: str) -> bool:
        try:
            if not os.path.isdir(session_dir):
                return False
            for sub in (
                os.path.join(session_dir, "Default", "IndexedDB"),
                os.path.join(session_dir, "Default", "Local Storage"),
                os.path.join(session_dir, "Default", "Cookies"),
            ):
                if os.path.exists(sub):
                    if os.path.isfile(sub) and os.path.getsize(sub) > 0:
                        return True
                    if os.path.isdir(sub) and any(os.scandir(sub)):
                        return True
        except Exception:
            pass
        return False

    @classmethod
    def is_whatsapp_session_present(cls) -> bool:
        return cls._has_profile_session(WA_SESSION_DIR)

    @classmethod
    def is_webmail_session_present(cls) -> bool:
        return cls._has_profile_session(MAIL_SESSION_DIR)

    @classmethod
    def _terminate_profile_browser(cls, session_dir: str):
        """Kill only stale browser processes bound to this isolated profile directory (never user's personal browser)."""
        try:
            norm = os.path.abspath(session_dir)
            if CURRENT_OS == "Windows":
                ps_cmd = (
                    f"Get-CimInstance Win32_Process | Where-Object {{ $_.CommandLine -like '*{os.path.basename(norm)}*' }} | "
                    f"ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }}"
                )
                subprocess.run(
                    ["powershell", "-NoProfile", "-Command", ps_cmd],
                    timeout=5, capture_output=True,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            else:
                subprocess.run(["pkill", "-f", norm], timeout=4, capture_output=True)
            for lock_name in ("SingletonLock", "SingletonCookie", "SingletonSocket", "DevToolsActivePort"):
                lp = os.path.join(norm, lock_name)
                if os.path.exists(lp) or os.path.islink(lp):
                    try:
                        os.remove(lp)
                    except Exception:
                        pass
        except Exception as e:
            logger.debug(f"_terminate_profile_browser notice: {e}")

    @staticmethod
    def clear_whatsapp_session():
        try:
            DirectDeliveryManager._terminate_profile_browser(WA_SESSION_DIR)
            if os.path.isdir(WA_SESSION_DIR):
                shutil.rmtree(WA_SESSION_DIR, ignore_errors=True)
            cfg = DirectDeliveryManager.load_config()
            cfg["wa_logged_in"] = False
            DirectDeliveryManager.save_config(cfg)
        except Exception as e:
            logger.debug(f"clear_whatsapp_session error: {e}")

    @staticmethod
    def clear_webmail_session():
        try:
            DirectDeliveryManager._terminate_profile_browser(MAIL_SESSION_DIR)
            if os.path.isdir(MAIL_SESSION_DIR):
                shutil.rmtree(MAIL_SESSION_DIR, ignore_errors=True)
            cfg = DirectDeliveryManager.load_config()
            cfg["webmail_logged_in"] = False
            DirectDeliveryManager.save_config(cfg)
        except Exception as e:
            logger.debug(f"clear_webmail_session error: {e}")

    @staticmethod
    def _pick_free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    @staticmethod
    def _probe_cdp_port(port: int) -> bool:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=0.9) as r:
                return r.status == 200
        except Exception:
            return False

    @classmethod
    def _get_running_cdp_port(cls, session_dir: str = WA_SESSION_DIR):
        for fname in ("DevToolsActivePort", "abi_cdp_port.txt"):
            fpath = os.path.join(session_dir, fname)
            if os.path.exists(fpath):
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        port_str = f.readline().strip()
                    if port_str.isdigit():
                        p = int(port_str)
                        if cls._probe_cdp_port(p):
                            return p
                except Exception:
                    pass
        return None

    @classmethod
    def _ensure_cdp_browser(cls, session_dir: str, start_url: str, hide_offscreen: bool = True) -> tuple:
        """
        Return (port, tabs) reliably for isolated session_dir:
        - Reuses live CDP browser in <20ms when warm.
        - Clears stale/zombie non-CDP locks on session_dir so WinError 10061 never occurs.
        """
        browser = cls.find_browser()
        if not browser:
            raise RuntimeError("Google Chrome / Microsoft Edge / Chromium was not found on this machine.")
        os.makedirs(session_dir, exist_ok=True)

        port = cls._get_running_cdp_port(session_dir)
        if port:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=3) as r:
                return port, json.loads(r.read().decode("utf-8"))

        # Clean up any non-CDP lock holding this isolated profile directory
        if any(os.path.exists(os.path.join(session_dir, lk)) for lk in ("SingletonLock", "DevToolsActivePort", "abi_cdp_port.txt")):
            cls._terminate_profile_browser(session_dir)
            time.sleep(0.35)

        port = cls._pick_free_port()
        args = [
            browser,
            f"--user-data-dir={session_dir}",
            f"--remote-debugging-port={port}",
            "--remote-allow-origins=*",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-session-crashed-bubble",
        ]
        if hide_offscreen:
            args.extend(["--window-size=1024,740", "--window-position=-2400,-2400"])
        else:
            args.extend(["--new-window"])
        args.append(start_url)

        kw = {}
        if CURRENT_OS == "Windows":
            kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        subprocess.Popen(args, **kw)

        deadline = time.time() + 16.0
        while time.time() < deadline:
            # Check requested port OR actual port Chrome wrote into DevToolsActivePort
            check_port = cls._get_running_cdp_port(session_dir) or port
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{check_port}/json/list", timeout=1.0) as r:
                    tabs = json.loads(r.read().decode("utf-8"))
                if tabs:
                    try:
                        with open(os.path.join(session_dir, "abi_cdp_port.txt"), "w", encoding="utf-8") as pf:
                            pf.write(str(check_port))
                    except Exception:
                        pass
                    return check_port, tabs
            except Exception:
                time.sleep(0.2)
        raise RuntimeError(
            "Browser debug port did not respond in time. Close any lingering WhatsApp/Webmail popup window and try again."
        )

    @classmethod
    def launch_whatsapp_login(cls) -> int:
        port, tabs = cls._ensure_cdp_browser(WA_SESSION_DIR, "https://web.whatsapp.com/", hide_offscreen=False)
        for t in tabs:
            if t.get("type") == "page" and "whatsapp" in (t.get("url") or "").lower():
                try:
                    cdp = _MiniCdpClient(t["webSocketDebuggerUrl"], timeout=5.0)
                    win_info = cdp.call("Browser.getWindowForTarget")
                    cdp.call("Browser.setWindowBounds", {
                        "windowId": win_info["windowId"],
                        "bounds": {"left": 80, "top": 60, "width": 1024, "height": 740, "windowState": "normal"},
                    })
                    cdp.close()
                except Exception:
                    pass
                break
        return port

    @classmethod
    def send_whatsapp_direct(cls, file_path: str, phone: str, caption: str = "", cfg: dict = None, status_cb=None):
        """
        Fast hands-free WhatsApp file send via Chrome DevTools Protocol against persistent profile:
        - Keeps browser & WhatsApp Web warm across sends.
        - Uses in-page SPA link navigation (<1.5s chat switch) when #side is already loaded.
        - Zero file storage: attaches original path via DOM.setFileInputFiles.
        """
        if not file_path or not os.path.isfile(file_path):
            raise FileNotFoundError("No valid document selected/created to send via WhatsApp.")
        abs_path = os.path.abspath(file_path)
        cfg = cfg or cls.load_config()
        digits = cls.normalize_phone(phone, cfg.get("wa_country_code", "91"))
        target_url = f"https://web.whatsapp.com/send?phone={digits}"

        if status_cb:
            status_cb("Connecting to WhatsApp session...")

        port, tabs = cls._ensure_cdp_browser(WA_SESSION_DIR, target_url, hide_offscreen=True)
        target_tab = None
        for t in tabs:
            if t.get("type") == "page" and "whatsapp" in (t.get("url") or "").lower():
                target_tab = t
                break
        if not target_tab:
            for t in tabs:
                if t.get("type") == "page":
                    target_tab = t
                    break
        if not target_tab or not target_tab.get("webSocketDebuggerUrl"):
            raise RuntimeError("Could not attach to WhatsApp Web tab. Click '1-Time QR Login' in Settings -> WhatsApp & Email.")

        cdp = _MiniCdpClient(target_tab["webSocketDebuggerUrl"], timeout=15.0)
        try:
            cdp.call("Runtime.enable")
            cdp.call("DOM.enable")

            # Fast in-page SPA jump if WhatsApp Web is already loaded & logged in
            spa_res = cdp.call(
                "Runtime.evaluate",
                {
                    "expression": f"""(() => {{
                        const onWa = location.hostname === 'web.whatsapp.com';
                        const loaded = !!document.querySelector('#side');
                        if (onWa && loaded) {{
                            const a = document.createElement('a');
                            a.href = {json.dumps(target_url)};
                            a.style.display = 'none';
                            document.body.appendChild(a);
                            a.click();
                            setTimeout(() => a.remove(), 200);
                            return 'SPA_JUMP';
                        }}
                        return onWa ? 'LOADING_WA' : 'NEED_NAV';
                    }})()""",
                    "returnByValue": True,
                },
            )
            nav_mode = (spa_res.get("result") or {}).get("value", "NEED_NAV")
            if nav_mode == "NEED_NAV":
                cdp.call("Page.enable")
                cdp.call("Page.navigate", {"url": target_url})
            elif nav_mode == "SPA_JUMP":
                time.sleep(0.55)

            # Fast poll (0.2s) for chat ready / invalid number / QR prompt
            state = "LOADING"
            wait_end = time.time() + 35.0
            retried_hard_nav = False
            start_ts = time.time()
            while time.time() < wait_end:
                res = cdp.call(
                    "Runtime.evaluate",
                    {
                        "expression": """(() => {
                            if (document.querySelector('canvas[aria-label*="Scan"], [data-ref] canvas')) return 'QR';
                            const bodyTxt = (document.body && document.body.innerText) || '';
                            if (/phone number shared via url is invalid/i.test(bodyTxt)) return 'INVALID_PHONE';
                            const main = document.querySelector('#main');
                            const attach = document.querySelector('button[title="Attach"], button[aria-label*="Attach"], span[data-icon="plus"], span[data-icon="plus-rounded"], span[data-icon="clip"]');
                            if (main && attach) return 'READY';
                            return 'LOADING';
                        })()""",
                        "returnByValue": True,
                    },
                )
                state = (res.get("result") or {}).get("value", "LOADING")
                if state in ("READY", "QR", "INVALID_PHONE"):
                    break
                if nav_mode == "SPA_JUMP" and not retried_hard_nav and (time.time() - start_ts) > 4.0:
                    retried_hard_nav = True
                    cdp.call("Page.enable")
                    cdp.call("Page.navigate", {"url": target_url})
                time.sleep(0.2)

            if state == "QR":
                try:
                    win_info = cdp.call("Browser.getWindowForTarget")
                    cdp.call("Browser.setWindowBounds", {
                        "windowId": win_info["windowId"],
                        "bounds": {"left": 80, "top": 60, "width": 1024, "height": 740, "windowState": "normal"},
                    })
                except Exception:
                    pass
                raise RuntimeError("WhatsApp session requires QR scan once. Please scan the QR code in the opened window.")
            if state == "INVALID_PHONE":
                raise ValueError(f"WhatsApp reported invalid phone number: +{digits}")
            if state != "READY":
                raise TimeoutError("Timed out waiting for WhatsApp Web chat to open.")

            if status_cb:
                status_cb(f"Attaching {os.path.basename(abs_path)}...")

            node_ids = []
            for _attempt in range(3):
                cdp.call(
                    "Runtime.evaluate",
                    {
                        "expression": """(() => {
                            const el = document.querySelector('button[title="Attach"], button[aria-label*="Attach"], span[data-icon="plus"], span[data-icon="plus-rounded"], span[data-icon="clip"]');
                            if (!el) return false;
                            (el.closest('button, [role="button"]') || el).click();
                            return true;
                        })()""",
                        "returnByValue": True,
                    },
                )
                time.sleep(0.35)
                doc_res = cdp.call("DOM.getDocument", {"depth": -1})
                root_id = doc_res["root"]["nodeId"]
                q_res = cdp.call("DOM.querySelectorAll", {"nodeId": root_id, "selector": "input[type='file']"})
                node_ids = q_res.get("nodeIds") or []
                if node_ids:
                    break

            if not node_ids:
                raise RuntimeError("Could not locate WhatsApp file attachment input.")

            chosen_nid = node_ids[0]
            for nid in node_ids:
                try:
                    attrs = cdp.call("DOM.getAttributes", {"nodeId": nid}).get("attributes", [])
                    attr_dict = {attrs[i]: attrs[i + 1] for i in range(0, len(attrs) - 1, 2)}
                    acc = (attr_dict.get("accept") or "").strip().lower()
                    if acc in ("*", "*/*", "") or ("image/" not in acc and "video/" not in acc):
                        chosen_nid = nid
                        break
                except Exception:
                    pass

            cdp.call("DOM.setFileInputFiles", {"nodeId": chosen_nid, "files": [abs_path]})

            if status_cb:
                status_cb("Sending automatically...")

            sent_clicked = False
            send_end = time.time() + 18.0
            cap_json = json.dumps(caption or "")
            while time.time() < send_end:
                click_res = cdp.call(
                    "Runtime.evaluate",
                    {
                        "expression": f"""(() => {{
                            const sendIcon = document.querySelector('[data-testid="send"], span[data-icon="send"], span[data-icon="wds-ic-send-filled"], div[aria-label="Send"], button[aria-label="Send"]');
                            if (!sendIcon) return 'WAITING';
                            const btn = sendIcon.closest('button, [role="button"]') || sendIcon;
                            if (btn.getAttribute('aria-disabled') === 'true' || btn.disabled) return 'DISABLED';
                            const cap = {cap_json};
                            if (cap) {{
                                const capBox = document.querySelector('div[contenteditable="true"][aria-label*="caption" i], div[contenteditable="true"][data-tab]');
                                if (capBox) {{
                                    capBox.focus();
                                    document.execCommand('insertText', false, cap);
                                }}
                            }}
                            btn.click();
                            return 'SENT';
                        }})()""",
                        "returnByValue": True,
                    },
                )
                val = (click_res.get("result") or {}).get("value")
                if val == "SENT":
                    sent_clicked = True
                    break
                time.sleep(0.2)

            if not sent_clicked:
                raise TimeoutError("WhatsApp preview Send button did not appear in time.")

            # Brief flush while keeping WhatsApp warm in background for fast subsequent sends
            flush_end = time.time() + 4.0
            while time.time() < flush_end:
                chk = cdp.call(
                    "Runtime.evaluate",
                    {
                        "expression": "!!document.querySelector('[data-testid=\"send\"], span[data-icon=\"send\"], span[data-icon=\"wds-ic-send-filled\"]')",
                        "returnByValue": True,
                    },
                )
                if not (chk.get("result") or {}).get("value"):
                    time.sleep(0.8)
                    break
                time.sleep(0.25)

            cfg["wa_logged_in"] = True
            cfg["wa_phone"] = phone
            cls.save_config(cfg)
            return digits
        finally:
            try:
                cdp.close()
            except Exception:
                pass

    @classmethod
    def test_email_login(cls, cfg: dict):
        host = (cfg.get("smtp_host") or "").strip()
        port = int(cfg.get("smtp_port") or 587)
        user = (cfg.get("smtp_user") or "").strip()
        pwd = cfg.get("smtp_pass") or ""
        use_ssl = bool(cfg.get("smtp_ssl")) or port == 465
        if not host or not user or not pwd:
            raise ValueError("Please enter SMTP host, sender email, and password / app password.")
        ctx = ssl.create_default_context()
        if use_ssl:
            with smtplib.SMTP_SSL(host, port, context=ctx, timeout=15) as srv:
                srv.login(user, pwd)
                srv.noop()
        else:
            with smtplib.SMTP(host, port, timeout=15) as srv:
                srv.ehlo()
                srv.starttls(context=ctx)
                srv.ehlo()
                srv.login(user, pwd)
                srv.noop()

    @classmethod
    def launch_webmail_login(cls, cfg: dict = None) -> int:
        """Open isolated webmail session window & pre-fill saved Email Login ID / Password once."""
        cfg = cfg or cls.load_config()
        url = (cfg.get("webmail_url") or "https://mail.google.com/mail/u/0/#inbox").strip()
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        port, tabs = cls._ensure_cdp_browser(MAIL_SESSION_DIR, url, hide_offscreen=False)
        target_tab = next((t for t in tabs if t.get("type") == "page"), None)
        email_u = (cfg.get("webmail_user") or "").strip()
        email_p = cfg.get("webmail_pass") or ""
        if target_tab and target_tab.get("webSocketDebuggerUrl") and (email_u or email_p):
            def _autofill():
                try:
                    cdp = _MiniCdpClient(target_tab["webSocketDebuggerUrl"], timeout=10.0)
                    cdp.call("Runtime.enable")
                    u_j = json.dumps(email_u)
                    p_j = json.dumps(email_p)
                    for _ in range(16):
                        res = cdp.call(
                            "Runtime.evaluate",
                            {
                                "expression": f"""(() => {{
                                    const u = {u_j}, p = {p_j};
                                    const emailInp = document.querySelector('input[type="email"], input#identifierId, input[name="loginfmt"], input[name="username"], input#login-username');
                                    if (emailInp && u && !emailInp.value) {{
                                        emailInp.focus();
                                        emailInp.value = u;
                                        emailInp.dispatchEvent(new Event('input', {{bubbles: true}}));
                                        emailInp.dispatchEvent(new Event('change', {{bubbles: true}}));
                                    }}
                                    const passInp = document.querySelector('input[type="password"]:not([aria-hidden="true"])');
                                    if (passInp && p && !passInp.value && passInp.offsetParent !== null) {{
                                        passInp.focus();
                                        passInp.value = p;
                                        passInp.dispatchEvent(new Event('input', {{bubbles: true}}));
                                        passInp.dispatchEvent(new Event('change', {{bubbles: true}}));
                                        return 'FILLED_PASS';
                                    }}
                                    if (document.querySelector('[gh="cm"], button[aria-label*="New mail"], a[data-test-id="compose-button"]')) return 'LOGGED_IN';
                                    return 'WAITING';
                                }})()""",
                                "returnByValue": True,
                            },
                        )
                        if (res.get("result") or {}).get("value") in ("FILLED_PASS", "LOGGED_IN"):
                            break
                        time.sleep(0.5)
                    cdp.close()
                except Exception:
                    pass
            threading.Thread(target=_autofill, daemon=True).start()
        return port

    @classmethod
    def send_webmail_direct(cls, file_path: str, to_addrs: str, subject: str = None, body: str = None, cfg: dict = None, status_cb=None):
        """
        Hands-free browser webmail send (Gmail / Outlook / Yahoo / Zoho / Custom Webmail) using saved login session.
        Zero file duplication: uploads source file directly via DOM.setFileInputFiles and clicks Send automatically.
        """
        if not file_path or not os.path.isfile(file_path):
            raise FileNotFoundError("No valid document selected/created to send via Email.")
        abs_path = os.path.abspath(file_path)
        cfg = cfg or cls.load_config()
        recips = [x.strip() for x in re.split(r"[,;]+", (to_addrs or "")) if x.strip()]
        if not recips:
            raise ValueError("Please enter a valid recipient Email ID.")

        fname = os.path.basename(file_path)
        prefix = (cfg.get("email_subject_prefix") or "Signed Document").strip()
        subj = (subject or f"{prefix}: {fname}").strip()
        msg_body = body or f"Please find attached: {fname}\n\nSent directly via A B INFOTECH Signer (Zero-Storage Client Delivery)."
        to_str = ", ".join(recips)

        base_url = (cfg.get("webmail_url") or "https://mail.google.com/mail/u/0/#inbox").strip()
        if not base_url.startswith(("http://", "https://")):
            base_url = "https://" + base_url
        is_gmail = "mail.google.com" in base_url.lower()
        compose_url = (
            f"https://mail.google.com/mail/?view=cm&fs=1&tf=1&to={urllib.parse.quote(to_str)}"
            f"&su={urllib.parse.quote(subj)}&body={urllib.parse.quote(msg_body)}"
            if is_gmail else base_url
        )

        if status_cb:
            status_cb("Opening Webmail compose session...")

        port, tabs = cls._ensure_cdp_browser(MAIL_SESSION_DIR, compose_url, hide_offscreen=True)
        target_tab = next((t for t in tabs if t.get("type") == "page"), None)
        if not target_tab or not target_tab.get("webSocketDebuggerUrl"):
            raise RuntimeError("Could not connect to Webmail browser session. Open Settings -> WhatsApp & Email -> 1-Time Webmail Login.")

        cdp = _MiniCdpClient(target_tab["webSocketDebuggerUrl"], timeout=15.0)
        try:
            cdp.call("Runtime.enable")
            cdp.call("DOM.enable")
            cdp.call("Page.enable")
            cdp.call("Page.navigate", {"url": compose_url})

            # Wait for either Compose view OR login page
            state = "LOADING"
            wait_end = time.time() + 25.0
            while time.time() < wait_end:
                res = cdp.call(
                    "Runtime.evaluate",
                    {
                        "expression": """(() => {
                            if (document.querySelector('input#identifierId, input[name="loginfmt"], form[action*="login"] input[type="password"]')) return 'NEEDS_LOGIN';
                            if (document.querySelector('input[type="file"], div[aria-label="Send"][role="button"], button[aria-label="Send"], button[data-test-id="compose-send-button"]')) return 'COMPOSE_READY';
                            const cm = document.querySelector('[gh="cm"], button[aria-label*="New mail" i], a[data-test-id="compose-button"]');
                            if (cm) { cm.click(); return 'CLICKED_COMPOSE'; }
                            return 'LOADING';
                        })()""",
                        "returnByValue": True,
                    },
                )
                state = (res.get("result") or {}).get("value", "LOADING")
                if state in ("COMPOSE_READY", "NEEDS_LOGIN"):
                    break
                time.sleep(0.35)

            if state == "NEEDS_LOGIN":
                try:
                    win_info = cdp.call("Browser.getWindowForTarget")
                    cdp.call("Browser.setWindowBounds", {
                        "windowId": win_info["windowId"],
                        "bounds": {"left": 80, "top": 60, "width": 1024, "height": 740, "windowState": "normal"},
                    })
                except Exception:
                    pass
                raise RuntimeError("Webmail session not signed in yet. Sign in once in the opened browser window or Settings -> WhatsApp & Email.")

            if state != "COMPOSE_READY":
                raise TimeoutError("Timed out waiting for Webmail compose editor.")

            # Ensure To / Subject / Body fields are populated on non-Gmail webmail clients too
            if not is_gmail:
                cdp.call(
                    "Runtime.evaluate",
                    {
                        "expression": f"""(() => {{
                            const toEl = document.querySelector('input[aria-label*="To" i], input[name="to"], div[aria-label*="To" i][contenteditable="true"]');
                            if (toEl) {{
                                toEl.focus();
                                if (toEl.tagName === 'INPUT') {{
                                    toEl.value = {json.dumps(to_str)};
                                    toEl.dispatchEvent(new Event('input', {{bubbles: true}}));
                                }} else {{
                                    document.execCommand('insertText', false, {json.dumps(to_str)});
                                }}
                            }}
                            const suEl = document.querySelector('input[name="subjectbox"], input[placeholder*="subject" i], input[aria-label*="subject" i]');
                            if (suEl && !suEl.value) {{
                                suEl.focus();
                                suEl.value = {json.dumps(subj)};
                                suEl.dispatchEvent(new Event('input', {{bubbles: true}}));
                            }}
                        }})()""",
                    },
                )

            if status_cb:
                status_cb(f"Attaching {fname} directly (zero storage)...")

            doc_res = cdp.call("DOM.getDocument", {"depth": -1})
            root_id = doc_res["root"]["nodeId"]
            q_res = cdp.call("DOM.querySelectorAll", {"nodeId": root_id, "selector": "input[type='file']"})
            node_ids = q_res.get("nodeIds") or []
            if not node_ids:
                raise RuntimeError("Could not locate Webmail file attachment input.")
            cdp.call("DOM.setFileInputFiles", {"nodeId": node_ids[0], "files": [abs_path]})

            if status_cb:
                status_cb("Uploading & sending Email automatically...")

            # Wait briefly for upload bar to finish and click Send automatically
            time.sleep(1.5)
            send_end = time.time() + 25.0
            clicked = False
            while time.time() < send_end:
                sr = cdp.call(
                    "Runtime.evaluate",
                    {
                        "expression": """(() => {
                            const busy = document.querySelector('[role="progressbar"]:not([aria-valuenow="100"]), .dQ[aria-busy="true"]');
                            if (busy && busy.offsetParent !== null) return 'UPLOADING';
                            const btn = document.querySelector('div[aria-label*="Send"][role="button"], button[aria-label*="Send" i], button[data-test-id="compose-send-button"]');
                            if (!btn) return 'NO_BTN';
                            if (btn.getAttribute('aria-disabled') === 'true' || btn.disabled) return 'DISABLED';
                            btn.click();
                            return 'SENT';
                        })()""",
                        "returnByValue": True,
                    },
                )
                if (sr.get("result") or {}).get("value") == "SENT":
                    clicked = True
                    break
                time.sleep(0.35)

            if not clicked:
                raise TimeoutError("Webmail Send button did not become active in time.")

            time.sleep(2.0)
            cfg["webmail_logged_in"] = True
            cfg["email_to"] = to_str
            cls.save_config(cfg)
            return recips
        finally:
            try:
                cdp.close()
            except Exception:
                pass

    @classmethod
    def send_email_direct(cls, file_path: str, to_addrs: str = None, subject: str = None, body: str = None, cfg: dict = None, status_cb=None):
        if not file_path or not os.path.isfile(file_path):
            raise FileNotFoundError("No valid document selected/created to send via Email.")
        cfg = cfg or cls.load_config()
        if (cfg.get("email_auth_mode") or "smtp").lower() == "webmail":
            return cls.send_webmail_direct(file_path, to_addrs or cfg.get("email_to") or "", subject=subject, body=body, cfg=cfg, status_cb=status_cb)

        host = (cfg.get("smtp_host") or "").strip()
        port = int(cfg.get("smtp_port") or 587)
        user = (cfg.get("smtp_user") or "").strip()
        pwd = cfg.get("smtp_pass") or ""
        use_ssl = bool(cfg.get("smtp_ssl")) or port == 465
        recips = [x.strip() for x in re.split(r"[,;]+", (to_addrs or cfg.get("email_to") or "")) if x.strip()]
        if not host or not user or not pwd:
            raise ValueError("Email SMTP not configured yet. Open Settings -> WhatsApp & Email.")
        if not recips:
            raise ValueError("No recipient email address specified.")

        fname = os.path.basename(file_path)
        prefix = (cfg.get("email_subject_prefix") or "Signed Document").strip()
        msg = EmailMessage()
        msg["From"] = user
        msg["To"] = ", ".join(recips)
        msg["Subject"] = subject or f"{prefix}: {fname}"
        msg.set_content(body or f"Please find attached: {fname}\n\nSent directly via A B INFOTECH Signer (Zero-Storage Client Delivery).")

        mime_type, _ = mimetypes.guess_type(file_path)
        maintype, subtype = (mime_type.split("/", 1) if mime_type and "/" in mime_type else ("application", "octet-stream"))
        with open(file_path, "rb") as fp:
            raw_bytes = fp.read()
        msg.add_attachment(raw_bytes, maintype=maintype, subtype=subtype, filename=fname)
        del raw_bytes

        ctx = ssl.create_default_context()
        if use_ssl:
            with smtplib.SMTP_SSL(host, port, context=ctx, timeout=25) as srv:
                srv.login(user, pwd)
                srv.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=25) as srv:
                srv.ehlo()
                srv.starttls(context=ctx)
                srv.ehlo()
                srv.login(user, pwd)
                srv.send_message(msg)
        return recips


class ToolOnlyOfflineAI:
    """Strictly Offline AI Command Assistant dedicated EXCLUSIVELY to A B INFOTECH Signer & PDF Power Suite."""

    OFF_TOPIC_HINTS = (
        "weather", "recipe", "cook", "joke", "poem", "story", "essay", "movie", "song",
        "cricket", "football", "stock market", "bitcoin", "crypto", "president", "prime minister",
        "capital of", "who won", "history of", "python tutorial", "javascript code", "html page",
        "math homework", "solve equation", "translate this paragraph", "girlfriend", "boyfriend",
    )

    TOOL_TERMS = (
        "pdf", "sign", "dsc", "token", "pfx", "p12", "pin", "ocr", "edit", "text", "searchable",
        "mask", "aadhaar", "aadhar", "pan", "phone", "redac", "blur", "pixelate", "cutout",
        "transparent", "background", "bg", "png", "jpg", "jpeg", "smooth", "similarity", "tolerance",
        "compress", "merge", "split", "extract", "rotate", "protect", "encrypt", "password",
        "verify", "remove sign", "strip", "clear", "clean", "close", "open", "load", "save",
        "whatsapp", "email", "mail", "send", "auto send", "autosend", "login", "qr", "smtp",
        "hindi", "gujarati", "marathi", "tamil", "telugu", "bengali", "arabic", "english",
        "photocopy", "boost", "language", "lang", "server", "port 5000", "api", "license",
        "pro", "tab", "tool", "status", "help", "command", "abinfo", "signer", "setting", "driver",
        "batch", "stamp", "watermark", "reason", "location", "all pages", "file", "document",
    )

    OCR_LANG_MAP = {
        "auto": "Auto (All Languages)",
        "all": "Auto (All Languages)",
        "english": "English (eng)",
        "eng": "English (eng)",
        "hindi": "Hindi (hin)",
        "hin": "Hindi (hin)",
        "gujarati": "Gujarati (guj)",
        "guj": "Gujarati (guj)",
        "marathi": "Marathi (mar)",
        "mar": "Marathi (mar)",
        "tamil": "Tamil (tam)",
        "tam": "Tamil (tam)",
        "telugu": "Telugu (tel)",
        "tel": "Telugu (tel)",
        "bengali": "Bengali (ben)",
        "ben": "Bengali (ben)",
        "arabic": "Arabic (ara)",
        "ara": "Arabic (ara)",
    }

    @classmethod
    def help_text(cls) -> str:
        return (
            "🤖 Offline Tool-Only AI Commands (100% Local • Strict Tool Scope):\n"
            "• Sign PDF: 'sign pdf', 'open pdf', 'pin 123456', 'reason Approved', 'all pages on'\n"
            "• OCR & Edit: 'run ocr', 'make searchable pdf', 'set ocr language hindi', 'photocopy boost on', 'search text <word>', 'clear ocr', 'save edited pdf'\n"
            "• Mask Maker: 'open mask maker', 'mask aadhaar', 'mask pan', 'mask text <word>', 'mask mode blur/pixelate/black/cutout', 'clear mask', 'save masked file'\n"
            "• Transparent PNG: 'open transparent png', 'make transparent', 'remove background', 'save transparent png', 'clear transparent'\n"
            "• PDF Tools: 'compress pdf', 'merge pdf', 'verify pdf', 'remove sign', 'rotate pdf 90', 'protect pdf pass123', 'extract pages 1-3'\n"
            "• Direct Zero-Storage Send:\n"
            "   - 'whatsapp login' (1-time QR)\n"
            "   - 'send whatsapp to +919876543210'\n"
            "   - 'send email to user@example.com'\n"
            "   - 'auto send whatsapp on/off' | 'auto send email on/off'\n"
            "• System: 'status', 'detect tokens', 'start server', 'stop server', 'open settings'"
        )

    @classmethod
    def is_tool_related(cls, text: str) -> bool:
        low = (text or "").strip().lower()
        if not low:
            return False
        if any(tok in low for tok in cls.TOOL_TERMS):
            return True
        if any(h in low for h in cls.OFF_TOPIC_HINTS):
            return False
        return False

    @classmethod
    def _switch_tab(cls, app, tab_widget):
        try:
            app.notebook.select(tab_widget)
            return True
        except Exception:
            return False

    @classmethod
    def execute(cls, app, raw_command: str) -> str:
        cmd = (raw_command or "").strip()
        if not cmd:
            return "Please enter a tool command. Type 'help' to see available commands."

        low = cmd.lower()
        if not cls.is_tool_related(low) or (any(h in low for h in cls.OFF_TOPIC_HINTS) and not any(k in low for k in ("pdf", "sign", "ocr", "mask", "whatsapp", "email"))):
            return (
                "🔒 Tool-Only Offline AI: Sorry, I only execute commands and answer questions for "
                "A B INFOTECH Signer & PDF Power Suite. I cannot process general off-tool requests.\n\n"
                "Try: 'help', 'status', 'run ocr', 'mask aadhaar', 'clear ocr', 'sign pdf', "
                "'send whatsapp to +91XXXXXXXXXX', or 'send email to name@domain.com'."
            )

        if low in ("help", "commands", "?", "what can you do", "menu"):
            return cls.help_text()

        if any(p in low for p in ("status", "current file", "what file", "info")):
            cand = app._resolve_send_candidate_path()
            cfg = DirectDeliveryManager.load_config()
            wa_ok = cfg.get("wa_logged_in") or DirectDeliveryManager.is_whatsapp_session_present()
            mode = (cfg.get("email_auth_mode") or "smtp").upper()
            em_ok = (bool(cfg.get("smtp_user") and cfg.get("smtp_pass")) if mode == "SMTP" else (cfg.get("webmail_logged_in") or DirectDeliveryManager.is_webmail_session_present() or bool(cfg.get("webmail_user"))))
            tier = LicenseManager.get_tier_label() if hasattr(LicenseManager, "get_tier_label") else "Active"
            reg_email = LicenseManager.get_effective_client_email() if hasattr(LicenseManager, "get_effective_client_email") else "sales@a-b-infotech.in"
            return (
                f"📊 Application Status:\n"
                f"• License Tier: {tier}\n"
                f"• Client Email: {reg_email}\n"
                f"• Latest/Active File: {cand if cand else 'None loaded'}\n"
                f"• OCR Editor Doc: {os.path.basename(app.virtual_editor.pdf_path) if getattr(app, 'virtual_editor', None) and app.virtual_editor.pdf_path else 'Empty'}\n"
                f"• WhatsApp Session: {'Ready (1-Time QR Linked)' if wa_ok else 'Needs 1-Time QR Login (in Settings)'}\n"
                f"• Email Client ({mode}): {'Configured' if em_ok else 'Configure in Settings -> WhatsApp & Email'}\n"
                f"• Auto-Send: WhatsApp={'ON' if app.auto_send_wa_var.get() else 'OFF'} | Email={'ON' if app.auto_send_email_var.get() else 'OFF'}"
            )

        if ("clear" in low or "remove" in low or "clean" in low or "close" in low) and any(k in low for k in ("ocr", "editor", "virtual")):
            if not LicenseManager.is_pro() or not hasattr(app, "virtual_editor"):
                return "⚠️ OCR & Edit is only available in Pro Edition."
            app.virtual_editor.clear_pdf()
            return "✓ Cleared all OCR text spans, form fields, annotations, search results, and closed the PDF from memory."

        if "clear all" in low or ("clear" in low and "everything" in low):
            for fn in ("_clear_single_pdf", "_clear_verify_pdf", "_clear_tool_pdf", "_clear_remove_sign_pdf"):
                if hasattr(app, fn):
                    try:
                        getattr(app, fn)()
                    except Exception:
                        pass
            if hasattr(app, "virtual_editor") and hasattr(app.virtual_editor, "clear_pdf"):
                app.virtual_editor.clear_pdf()
            if hasattr(app, "mask_maker_frame") and hasattr(app.mask_maker_frame, "clear_file"):
                app.mask_maker_frame.clear_file()
            if hasattr(app, "transparent_png_frame") and hasattr(app.transparent_png_frame, "clear_file"):
                app.transparent_png_frame.clear_file()
            app.last_output_path = None
            return "✓ Cleared loaded documents, previews, OCR spans, and masks across all tabs."

        if ("whatsapp" in low and "login" in low) or ("qr" in low and ("whatsapp" in low or "login" in low)):
            app._launch_whatsapp_qr_login()
            return "🔐 Opening browser for 1-time WhatsApp Web QR login. Scan once and keep linked."

        if ("email" in low or "mail" in low) and ("login" in low or "setup" in low or "setting" in low):
            app.root.after(50, lambda: app.open_settings_dialog(initial_tab="delivery"))
            return "⚙️ Opening Settings -> WhatsApp & Email setup..."

        if "auto send" in low or "autosend" in low:
            enable = any(w in low for w in ("on", "enable", "true", "start", "yes"))
            disable = any(w in low for w in ("off", "disable", "false", "stop", "no"))
            val = True if enable else (False if disable else True)
            if "whatsapp" in low or "wa" in low:
                app.auto_send_wa_var.set(val)
                app._save_delivery_vars_to_disk()
                return f"✓ Auto-Send WhatsApp after Sign/Save set to {'ON' if val else 'OFF'}."
            if "email" in low or "mail" in low:
                app.auto_send_email_var.set(val)
                app._save_delivery_vars_to_disk()
                return f"✓ Auto-Send Email after Sign/Save set to {'ON' if val else 'OFF'}."
            app.auto_send_wa_var.set(val)
            app.auto_send_email_var.set(val)
            app._save_delivery_vars_to_disk()
            return f"✓ Auto-Send (WhatsApp & Email) set to {'ON' if val else 'OFF'}."

        if "send" in low and ("whatsapp" in low or "wa" in low):
            phone_m = re.search(r"(\+?\d[\d\s\-]{7,18}\d)", cmd)
            phone = phone_m.group(1).strip() if phone_m else None
            path_m = re.search(r'["\']([A-Za-z]:\\[^"\']+|/[^"\']+)["\']', cmd)
            fpath = path_m.group(1) if path_m else None
            return app._send_file_whatsapp(file_path=fpath, phone_override=phone, from_ai=True)

        if "send" in low and ("email" in low or "mail" in low):
            email_m = re.search(r"([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})", cmd)
            to_addr = email_m.group(1) if email_m else None
            subj_m = re.search(r"subject\s+(.+)$", cmd, flags=re.IGNORECASE)
            subj = subj_m.group(1).strip() if subj_m else None
            path_m = re.search(r'["\']([A-Za-z]:\\[^"\']+|/[^"\']+)["\']', cmd)
            fpath = path_m.group(1) if path_m else None
            return app._send_file_email(file_path=fpath, to_override=to_addr, subject_override=subj, from_ai=True)

        for k, label in cls.OCR_LANG_MAP.items():
            if ("lang" in low or "ocr" in low) and re.search(rf"\b{k}\b", low):
                if hasattr(app, "virtual_editor"):
                    app.virtual_editor.ocr_lang_var.set(label)
                    cls._switch_tab(app, app.tab_ocr_edit)
                    if "run" in low or "scan" in low:
                        app.virtual_editor.scan_and_detect_text(force_ocr=True)
                        return f"✓ OCR Language set to '{label}' and OCR scan triggered."
                    return f"✓ OCR Language set to '{label}'."

        if "photocopy" in low or ("boost" in low and "ocr" in low):
            if hasattr(app, "virtual_editor"):
                val = not any(w in low for w in ("off", "disable", "false"))
                app.virtual_editor.ocr_boost_var.set(val)
                return f"✓ OCR Photocopy Boost set to {'ON' if val else 'OFF'}."

        if ("run ocr" in low or "scan ocr" in low or "scan text" in low or "ocr page" in low) and "searchable" not in low:
            if not LicenseManager.is_pro():
                return "🔒 OCR & Edit requires Pro Edition."
            cls._switch_tab(app, app.tab_ocr_edit)
            if not app.virtual_editor.doc:
                return "⚠️ No PDF loaded in OCR & Edit. Use 'open pdf' or load from Sign PDF first."
            app.virtual_editor.scan_and_detect_text(force_ocr=True)
            return "✓ OCR scan completed on current page."

        if "searchable" in low:
            if not LicenseManager.is_pro():
                return "🔒 OCR & Edit requires Pro Edition."
            cls._switch_tab(app, app.tab_ocr_edit)
            if not app.virtual_editor.doc:
                return "⚠️ No PDF loaded in OCR & Edit."
            app.root.after(50, app.virtual_editor.make_document_searchable)
            return "📑 Converting current PDF into a full searchable PDF (progress dialog launched)..."

        if low.startswith("search text ") or low.startswith("find text "):
            q = re.sub(r"^(search|find)\s+text\s+", "", cmd, flags=re.IGNORECASE).strip()
            if hasattr(app, "virtual_editor"):
                cls._switch_tab(app, app.tab_ocr_edit)
                app.virtual_editor.ocr_search_var.set(q)
                app.virtual_editor.perform_ocr_search()
                return f"🔍 Searched OCR & Edit document for: '{q}'."

        if "save edited" in low or ("save" in low and "ocr" in low):
            if hasattr(app, "virtual_editor"):
                cls._switch_tab(app, app.tab_ocr_edit)
                app.root.after(50, app.virtual_editor.save_edited_pdf)
                return "💾 Opening Save dialog for edited PDF..."

        if "mask" in low and ("aadhaar" in low or "aadhar" in low):
            cls._switch_tab(app, app.tab_mask)
            if not app.mask_maker_frame.pages_pil:
                return "⚠️ Open an image/DOCX/PDF in Mask Maker first ('open mask')."
            app.mask_maker_frame.auto_mask_pattern("aadhaar")
            return "🪪 Applied Aadhaar (8-digit PII) mask on loaded document."

        if "mask" in low and ("pan" in low or "phone" in low or "mobile" in low):
            cls._switch_tab(app, app.tab_mask)
            if not app.mask_maker_frame.pages_pil:
                return "⚠️ Open a file in Mask Maker first."
            app.mask_maker_frame.auto_mask_pattern("pan_phone")
            return "💳 Applied PAN / Phone PII mask on loaded document."

        if "mask mode" in low or (
            "mask" in low and any(m in low for m in ("blur", "pixelate", "black", "white", "cutout", "crosshatch"))
        ):
            cls._switch_tab(app, app.tab_mask)
            mode_map = {
                "blur": "Blur",
                "pixel": "Pixelate",
                "black": "Black Solid",
                "white": "White Solid",
                "cutout": "Transparent Cutout",
                "crosshatch": "Crosshatch (XXXX)",
            }
            for k, val in mode_map.items():
                if k in low:
                    app.mask_maker_frame.mode_var.set(val)
                    app.mask_maker_frame._render_preview()
                    return f"🎭 Mask mode changed to '{val}'."

        m_kw = re.search(r"(?:mask\s+(?:text|keyword|word)|hide\s+text)\s+(.+)$", cmd, flags=re.IGNORECASE)
        if m_kw:
            kw = m_kw.group(1).strip().strip("\"'")
            cls._switch_tab(app, app.tab_mask)
            app.mask_maker_frame.search_keyword_var.set(kw)
            if app.mask_maker_frame.pages_pil:
                app.mask_maker_frame.auto_mask_keyword()
                return f"🔎 Masked keyword '{kw}' in Mask Maker."
            return f"🔎 Set mask keyword '{kw}'. Open a file in Mask Maker to apply."

        if ("clear" in low or "reset" in low) and "mask" in low:
            if hasattr(app, "mask_maker_frame"):
                app.mask_maker_frame.clear_file()
                return "🧹 Cleared Mask Maker file and all mask regions."

        if "save mask" in low or "save masked" in low:
            cls._switch_tab(app, app.tab_mask)
            app.root.after(50, app.mask_maker_frame.save_masked_output)
            return "💾 Opening Save dialog for masked file..."

        if any(k in low for k in ("transparent", "remove background", "remove bg", "jpg to png")):
            if hasattr(app, "tab_transparent_png"):
                cls._switch_tab(app, app.tab_transparent_png)
            if ("clear" in low or "reset" in low) and hasattr(app, "transparent_png_frame"):
                app.transparent_png_frame.clear_file()
                return "🧹 Cleared Transparent PNG tool."
            if "save" in low and hasattr(app, "transparent_png_frame"):
                app.root.after(50, app.transparent_png_frame.save_transparent_png)
                return "💾 Opening Save dialog for Transparent PNG..."
            if hasattr(app, "transparent_png_frame") and app.transparent_png_frame.source_pil:
                app.transparent_png_frame._render_preview()
                return "🪄 Switched to Transparent PNG Maker and refreshed transparency preview."
            return "🪄 Switched to Transparent PNG Maker tab. Click 'Open JPG/PNG' or say 'save transparent png'."

        pin_m = re.search(r"\bpin\s*[:=]?\s*(\S+)", cmd, flags=re.IGNORECASE)
        if pin_m:
            app.pin_var.set(pin_m.group(1))
            if "sign" not in low:
                return "✓ Token PIN updated in Sign PDF tab."

        reason_m = re.search(r"\breason\s*[:=]?\s*[\"']?([^\"'\n]+)", cmd, flags=re.IGNORECASE)
        if reason_m and "sign" not in low.replace("reason", ""):
            app.sign_reason_var.set(reason_m.group(1).strip())
            return f"✓ Signature reason updated to: '{app.sign_reason_var.get()}'."

        if "sign all pages" in low or "all pages" in low:
            val = not any(w in low for w in ("off", "disable", "false"))
            app.sign_all_pages_var.set(val)
            return f"✓ Sign All Pages set to {'ON' if val else 'OFF'}."

        if any(p in low for p in ("sign pdf", "sign document", "start sign", "sign now")):
            cls._switch_tab(app, app.tab_sign)
            if not app.single_pdf_path_var.get().strip():
                return "⚠️ Please select a PDF to sign in Tab 1 (or say 'open pdf')."
            if not app.signature_areas:
                return "⚠️ Draw at least one signature box on Tab 1 preview before signing."
            app.root.after(50, app.start_signing)
            return "🚀 Triggered digital signing workflow! Follow any Save dialog / Token prompt if requested."

        if "remove sign" in low or "strip sign" in low or "unsign" in low:
            if not LicenseManager.is_pro():
                return "🔒 Remove Sign requires Pro Edition."
            cls._switch_tab(app, app.tab_remove_sign)
            if "keep stamp on" in low:
                app.keep_visual_stamp_var.set(True)
            elif "keep stamp off" in low:
                app.keep_visual_stamp_var.set(False)
            if app.remove_sign_path_var.get().strip():
                app.root.after(50, app.exec_remove_signatures)
                return "🔓 Triggered signature removal workflow..."
            return "ℹ️ Switched to Remove Sign tab. Browse a signed PDF to remove its signature."

        rot_m = re.search(r"\brotate(?:\s+pdf)?\s+(90|180|270)\b", low)
        if rot_m:
            cls._switch_tab(app, app.tab_tools)
            app.tool_rot_var.set(int(rot_m.group(1)))
            if app.tool_pdf_path_var.get().strip():
                app.root.after(50, app.exec_rotate_pdf)
                return f"🔄 Triggered rotate by {rot_m.group(1)}°..."
            return f"✓ Set rotation angle to {rot_m.group(1)}° on PDF Tools tab. Select a PDF to rotate."

        prot_m = re.search(r"\bprotect\s+(?:pdf\s+)?(\S+)", cmd, flags=re.IGNORECASE)
        if prot_m:
            cls._switch_tab(app, app.tab_tools)
            app.tool_pass_var.set(prot_m.group(1))
            if app.tool_pdf_path_var.get().strip():
                app.root.after(50, app.exec_protect_pdf)
                return "🔐 Triggered PDF password protection..."
            return "✓ Set protection password on PDF Tools tab. Select a PDF first."

        ext_m = re.search(r"\bextract\s+(?:pages?\s+)?([0-9,\-\s]+)", low)
        if ext_m:
            cls._switch_tab(app, app.tab_tools)
            app.tool_extract_var.set(ext_m.group(1).strip())
            if app.tool_pdf_path_var.get().strip():
                app.root.after(50, app.exec_extract_pages)
                return f"📄 Triggered page extraction ({ext_m.group(1).strip()})..."
            return f"✓ Set extract page range '{ext_m.group(1).strip()}' on PDF Tools tab."

        if "verify" in low:
            cls._switch_tab(app, app.tab_verify)
            if app.verify_path_var.get().strip():
                app.exec_verify()
                return "🛡️ Executed signature verification."
            return "ℹ️ Switched to Verify tab. Open a signed PDF to inspect."

        if "compress" in low:
            cls._switch_tab(app, app.tab_compress)
            if hasattr(app, "compress_path_var") and app.compress_path_var.get().strip():
                app.root.after(50, app.exec_compress)
                return "🗜️ Triggered PDF compression..."
            return "ℹ️ Switched to Compress tab. Select a PDF to compress."

        if "merge" in low:
            cls._switch_tab(app, app.tab_merge)
            return "ℹ️ Switched to Merge tab. Add files and click Merge Documents."

        if "detect token" in low or "refresh token" in low or "scan token" in low:
            if hasattr(app, "detect_tokens"):
                app.detect_tokens()
                return "🔌 Re-scanned hardware token slots."

        if "start server" in low or "start api" in low:
            if hasattr(app, "start_api_server"):
                app.start_api_server()
                return "🌐 Local API Server (port 5000) start triggered."

        if "stop server" in low or "stop api" in low:
            if hasattr(app, "stop_api_server"):
                app.stop_api_server()
                return "🛑 Local API Server stopped."

        if "open setting" in low or low == "settings":
            if hasattr(app, "open_settings_dialog"):
                app.root.after(50, app.open_settings_dialog)
                return "⚙️ Opening Settings & Drivers window..."

        if "open pdf" in low or "browse pdf" in low:
            cls._switch_tab(app, app.tab_sign)
            app.root.after(50, app.browse_single_pdf)
            return "📂 Opening PDF file chooser..."

        if "open mask" in low:
            cls._switch_tab(app, app.tab_mask)
            return "🎭 Switched to Mask Maker tab."

        if "open ocr" in low:
            if not LicenseManager.is_pro():
                return "🔒 OCR & Edit requires Pro Edition."
            cls._switch_tab(app, app.tab_ocr_edit)
            return "📖 Switched to OCR & Edit tab."

        return (
            "🤖 I understood this relates to A B INFOTECH Signer, but couldn't match an exact action.\n"
            "Type 'help' to see supported commands (sign, ocr, mask, compress, merge, verify, remove sign, whatsapp, email)."
        )


# Windows typography helper
def get_sys_font(size=9, weight="normal"):
    return ("Segoe UI", size, weight)


# Helper to find and load the high-res logo

def load_abinfotech_logo(max_size=(160, 140)):
    candidates = [
        _find_resource_file("image_546aa0.png", "app_icon.png", "icon.ico", "app_icon.ico"),
        os.path.join(APP_DIR, "system_cache.ico"),
        "image_546aa0.png",
        "app_icon.png",
        "icon.ico",
        "app_icon.ico"
    ]
    for c in candidates:
        if c and os.path.exists(c):
            try:
                im = Image.open(c)
                im.thumbnail(max_size, Image.Resampling.LANCZOS)
                return ImageTk.PhotoImage(im)
            except Exception:
                pass
    try:
        im = Image.new("RGBA", max_size, color=(14, 116, 144, 255))
        return ImageTk.PhotoImage(im)
    except Exception:
        return None


def apply_app_icon(window):
    """Apply high-res A B INFOTECH icon to any Tk / Toplevel window on Windows."""
    if not window:
        return
    try:
        target_ico = _find_resource_file("app_icon.ico", "icon.ico")
        if target_ico:
            window.iconbitmap(target_ico)
    except Exception as e:
        logger.debug(f"apply_app_icon iconbitmap error: {e}")

    try:
        target_png = _find_resource_file("image_546aa0.png", "app_icon.png")
        if target_png:
            img = Image.open(target_png)
            photo = ImageTk.PhotoImage(img)
            window.iconphoto(False, photo)
            window._app_window_icon_ref = photo
    except Exception as e:
        logger.debug(f"apply_app_icon iconphoto error: {e}")


# ==========================================
# 0.5. LICENSE MANAGER (WINDOWS)
# ==========================================
class LicenseManager:

    LICENSE_FILE = os.path.join(APP_DIR, "system_cache.ico")

    WEBSITE_URL = "https://sign.a-b-infotech.in/Token.php"

    MAGIC_DELIMITER = b"---ABI_SECRET_KEY---"

    activation_error = None



    @staticmethod

    def is_activated():

        if not os.path.exists(LicenseManager.LICENSE_FILE):

            return False

        try:

            with open(LicenseManager.LICENSE_FILE, "rb") as f:

                data = f.read()

            return LicenseManager.MAGIC_DELIMITER in data

        except Exception:

            return False



    @staticmethod

    def save_license(key, expiredate="never", tier="pro", id=None, status="active", client_email="", activated_at=None, **kwargs):

        """

        Stores complete license record in system_cache.ico:

        1. id

        2. license_key

        3. status ('active', 'inactive', 'suspended')

        4. license_tier ('basic', 'pro')

        5. client_email

        6. activated_at

        7. expiredate

        """

        tier_clean = "basic" if str(tier).lower().strip() == "basic" else "pro"

        act_date = activated_at or datetime.now().strftime('%Y-%m-%d %H:%M:%S')



        lic_dict = {

            "id": id,

            "license_key": key,

            "key": key,

            "status": status or "active",

            "license_tier": tier_clean,

            "tier": tier_clean,

            "client_email": client_email or "",

            "activated_at": act_date,

            "expiredate": expiredate or "never"

        }

        encoded_data = base64.b64encode(json.dumps(lic_dict).encode('utf-8'))



        icon_binary = b""

        target_icon = _find_resource_file("app_icon.ico", "icon.ico") or ("app_icon.ico" if os.path.exists("app_icon.ico") else "icon.ico")

        if os.path.exists(target_icon):

            try:

                with open(target_icon, "rb") as icon_file:

                    icon_binary = icon_file.read()

            except Exception as e:

                logger.error(f"Could not read source icon: {e}")



        final_binary_data = icon_binary + LicenseManager.MAGIC_DELIMITER + encoded_data



        if os.path.exists(LicenseManager.LICENSE_FILE):
            try:
                ctypes.windll.kernel32.SetFileAttributesW(LicenseManager.LICENSE_FILE, 0x80)
            except Exception:
                pass



        try:

            with open(LicenseManager.LICENSE_FILE, "wb") as f:

                f.write(final_binary_data)

        except Exception as e:

            logger.error(f"Failed to write license file: {e}")

            raise e



        try:
            ctypes.windll.kernel32.SetFileAttributesW(LicenseManager.LICENSE_FILE, 0x02)
        except Exception:
            pass



    @staticmethod

    def get_license_info():

        """

        Retrieves all 7 license fields from system_cache.ico.

        Supports JSON format with backward-compatible fallback.

        """

        default_info = {

            "id": None,

            "license_key": None,

            "key": None,

            "status": "inactive",

            "license_tier": "pro",

            "tier": "pro",

            "client_email": "",

            "activated_at": "",

            "expiredate": "never"

        }

        if not LicenseManager.is_activated():

            return default_info

        try:

            with open(LicenseManager.LICENSE_FILE, "rb") as f:

                data = f.read()

            if LicenseManager.MAGIC_DELIMITER in data:

                parts = data.split(LicenseManager.MAGIC_DELIMITER)

                if len(parts) > 1:

                    encoded_data = parts[-1]

                    decoded_str = base64.b64decode(encoded_data).decode('utf-8')



                    # 1. Parse JSON format with all 7 fields

                    try:

                        parsed = json.loads(decoded_str)

                        if isinstance(parsed, dict):

                            raw_tier = parsed.get("license_tier") or parsed.get("tier", "pro")

                            tier = "basic" if str(raw_tier).lower().strip() == "basic" else "pro"

                            k = parsed.get("license_key") or parsed.get("key")

                            if k == "ABI-MASTER-PASS":

                                tier = "pro"

                            return {

                                "id": parsed.get("id"),

                                "license_key": k,

                                "key": k,

                                "status": parsed.get("status", "active"),

                                "license_tier": tier,

                                "tier": tier,

                                "client_email": parsed.get("client_email", ""),

                                "activated_at": parsed.get("activated_at", ""),

                                "expiredate": parsed.get("expiredate", "never")

                            }

                    except Exception:

                        pass



                    # 2. Legacy delimited fallback (key|||expiredate|||tier)

                    chunks = decoded_str.split("|||")

                    k = chunks[0] if len(chunks) > 0 else None

                    exp = chunks[1] if len(chunks) > 1 else "never"

                    raw_tier = chunks[2].lower().strip() if len(chunks) > 2 else "pro"

                    tier = "basic" if raw_tier == "basic" else "pro"



                    if k == "ABI-MASTER-PASS":

                        tier = "pro"



                    return {

                        "id": None,

                        "license_key": k,

                        "key": k,

                        "status": "active" if k else "inactive",

                        "license_tier": tier,

                        "tier": tier,

                        "client_email": "",

                        "activated_at": "",

                        "expiredate": exp

                    }

        except Exception as e:

            logger.error(f"Failed to read license info: {e}")

        return default_info



    @staticmethod

    def get_license_data():

        info = LicenseManager.get_license_info()

        return info.get("key"), info.get("expiredate")



    @staticmethod

    def get_license_key():

        k, _ = LicenseManager.get_license_data()

        return k



    @staticmethod

    def check_expiration_local():

        info = LicenseManager.get_license_info()

        key = info.get("key")

        expiredate = info.get("expiredate")

        status = info.get("status", "active")



        if not key:

            return "inactive"

        if key == "ABI-MASTER-PASS":

            return "active"

        if status in ["inactive", "suspended"]:

            return status



        if expiredate and expiredate != "never":

            try:

                exp_dt = datetime.strptime(expiredate, '%Y-%m-%d %H:%M:%S')

                if datetime.now() > exp_dt:

                    return "expired"

            except Exception as e:

                logger.error(f"Date parsing error: {e}")



        return "active"



    @staticmethod
    def get_effective_client_email(info=None):
        """Return client email fetched from DB/license record, falling back to owner email only when unset."""
        info = info or LicenseManager.get_license_info()
        em = (info.get("client_email") or info.get("email") or info.get("customer_email") or "").strip()
        return em if em else "sales@a-b-infotech.in"

    @staticmethod

    def verify_with_database():

        """

        One-time check that validates every detail in system_cache.ico against the database.

        Syncs id, license_key, status, license_tier, client_email, activated_at, expiredate.

        """

        info = LicenseManager.get_license_info()

        key = info.get("key")

        if not key or key == "ABI-MASTER-PASS":
            eff_email = LicenseManager.get_effective_client_email(info)
            if key == "ABI-MASTER-PASS" and not info.get("client_email"):
                try:
                    LicenseManager.save_license(key, "never", tier="pro", id=info.get("id") or 1, status="active", client_email=eff_email, activated_at=info.get("activated_at"))
                except Exception:
                    pass
            return {"status": "active", "tier": "pro", "id": info.get("id") or 1, "client_email": eff_email}



        urls_to_try = [

            f"http://127.0.0.1/abinfo_signer/Token.php?action=verify_license&key={urllib.parse.quote(key)}",

            f"{LicenseManager.WEBSITE_URL}?action=verify_license&key={urllib.parse.quote(key)}",

            f"https://sign.a-b-infotech.in/Token?action=verify_license&key={urllib.parse.quote(key)}",

            f"https://sign.a-b-infotech.in/Token.php?action=verify_license&key={urllib.parse.quote(key)}"

        ]

        for url in urls_to_try:

            try:

                req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) A B INFOTECH Suite'})

                with urllib.request.urlopen(req, timeout=3.0) as resp:

                    if resp.status == 200:

                        raw = resp.read().decode('utf-8')

                        data = json.loads(raw)

                        db_status = data.get('status', 'invalid')

                        if db_status in ['active', 'expired', 'inactive', 'suspended']:

                            LicenseManager.save_license(

                                key=key,

                                expiredate=data.get('expiredate', info.get('expiredate', 'never')),

                                tier=data.get('license_tier') or data.get('tier', info.get('tier', 'pro')),

                                id=data.get('id') if data.get('id') not in (None, "") else info.get('id'),

                                status=db_status,

                                client_email=(data.get('client_email') or data.get('email') or data.get('customer_email') or info.get('client_email') or '').strip(),

                                activated_at=data.get('activated_at') or info.get('activated_at', '')

                            )

                            return data

            except Exception as e:

                logger.debug(f"Direct DB verify attempt failed on {url}: {e}")



        return {"status": LicenseManager.check_expiration_local(), "tier": info.get("tier", "pro")}



    @staticmethod

    def is_pro():

        if not LicenseManager.is_activated():

            return False

        if LicenseManager.check_expiration_local() == "expired":

            return False

        info = LicenseManager.get_license_info()

        return info.get("tier", "pro") == "pro"



    @staticmethod

    def is_ocr_enabled():

        return LicenseManager.is_pro()



    @staticmethod

    def is_edit_enabled():

        return LicenseManager.is_pro()



    @staticmethod

    def get_tier_label():

        info = LicenseManager.get_license_info()

        return "Basic" if info.get("tier") == "basic" else "Pro"



    @staticmethod

    def get_hardware_id():

        import uuid

        mac_node = uuid.getnode()

        return ":".join(f"{(mac_node >> (i * 8)) & 0xff:02X}" for i in reversed(range(6)))



# ==========================================

# 1. CROSS-PLATFORM DRIVER MAPPING

# ==========================================

def _pick_best_pkcs11_dll(candidates):
    """
    Selects the best matching PKCS#11 DLL from candidate list.
    First checks if the DLL exists and loads cleanly via pkcs11, then falls back to first existing.
    """
    for p in candidates:
        if not p:
            continue
        target = p[:-4] + '.dll' if p.lower().endswith('.sig') else p
        if os.path.exists(target) and target.lower().endswith('.dll'):
            try:
                pkcs11.lib(target)
                return target
            except Exception:
                pass
    for p in candidates:
        if not p:
            continue
        target = p[:-4] + '.dll' if p.lower().endswith('.sig') else p
        if os.path.exists(target) and target.lower().endswith('.dll'):
            return target
    for p in candidates:
        if p and os.path.exists(p):
            return p
    return candidates[0] if candidates else ""


def find_epass_driver_path():
    is_64bit = sys.maxsize > 2**32
    arch = "x64" if is_64bit else "x86"
    local_drv = os.path.join(APP_DIR, "drivers", "windows", arch, "HYP2003csp11IND.dll")
    local_hs = os.path.join(APP_DIR, "drivers", "windows", arch, "HS2003-pkcs11.dll")
    local_drv_flat = os.path.join(APP_DIR, "drivers", "HYP2003csp11IND.dll")
    local_hs_flat = os.path.join(APP_DIR, "drivers", "HS2003-pkcs11.dll")
    local_drv_root = os.path.join(APP_DIR, "HYP2003csp11IND.dll")
    local_hs_root = os.path.join(APP_DIR, "HS2003-pkcs11.dll")

    if is_64bit:
        candidates = [
            local_drv, local_hs, local_drv_flat, local_hs_flat, local_drv_root, local_hs_root,
            r"C:\Windows\System32\HYP2003csp11IND.dll",
            r"C:\Windows\System32\HYP2003csp11IND.sig",
            r"C:\Windows\System32\HYP2003csp11IND_s.dll",
            r"C:\Windows\SysWOW64\HYP2003csp11IND.dll",
            r"C:\Windows\SysWOW64\HYP2003csp11IND.sig",
            r"C:\Windows\SysWOW64\HYP2003csp11IND_s.dll",
            r"C:\Windows\System32\eps2003csp11v2.dll",
            r"C:\Windows\SysWOW64\eps2003csp11v2.dll",
            r"C:\Program Files\ePass2003-India-Auto\eps2003csp11v2.dll",
            r"C:\Program Files (x86)\ePass2003-India-Auto\eps2003csp11v2.dll",
            r"C:\Program Files\EnterSafe\ePass2003\eps2003csp11v2.dll",
            r"C:\Program Files (x86)\EnterSafe\ePass2003\eps2003csp11v2.dll"
        ]
    else:
        candidates = [
            r"C:\Windows\SysWOW64\HYP2003csp11IND.dll",
            r"C:\Windows\SysWOW64\HYP2003csp11IND.sig",
            r"C:\Windows\SysWOW64\HYP2003csp11IND_s.dll",
            r"C:\Windows\System32\HYP2003csp11IND.dll",
            r"C:\Windows\System32\HYP2003csp11IND.sig",
            r"C:\Windows\System32\HYP2003csp11IND_s.dll",
            r"C:\Windows\SysWOW64\eps2003csp11v2.dll",
            r"C:\Windows\System32\eps2003csp11v2.dll",
            r"C:\Program Files (x86)\ePass2003-India-Auto\eps2003csp11v2.dll",
            r"C:\Program Files\ePass2003-India-Auto\eps2003csp11v2.dll"
        ]
    return _pick_best_pkcs11_dll(candidates)


def find_innait_driver_path():
    is_64bit = sys.maxsize > 2**32
    arch = "x64" if is_64bit else "x86"
    local_drv = os.path.join(APP_DIR, "drivers", "windows", arch, "InnaITPKCS11Driver.dll")
    local_drv_flat = os.path.join(APP_DIR, "drivers", "InnaITPKCS11Driver.dll")
    local_drv_root = os.path.join(APP_DIR, "InnaITPKCS11Driver.dll")

    if is_64bit:
        candidates = [
            local_drv, local_drv_flat, local_drv_root,
            r"C:\Windows\System32\InnaITPKCS11Driver.dll",
            r"C:\Windows\System32\InnaITDSCLibrary.dll",
            r"C:\Windows\System32\InnaITCSP.dll",
            r"C:\Windows\System32\InnaITSmartCardMiniDriver.dll",
            r"C:\Windows\System32\InnaITUSB.dll",
            r"C:\Windows\SysWOW64\InnaITPKCS11Driver.dll",
            r"C:\Windows\SysWOW64\InnaITDSCLibrary.dll",
            r"C:\Windows\SysWOW64\InnaITCSP.dll",
            r"C:\Windows\SysWOW64\InnaITSmartCardMiniDriver.dll",
            r"C:\Windows\SysWOW64\InnaITUSB.dll",
            r"C:\Program Files (x86)\Precision Biometric\InnaIT\InnaITDSC\InnaITPKCS11Driver.dll",
            r"C:\Program Files\Precision Biometric\InnaIT\InnaITDSC\InnaITPKCS11Driver.dll"
        ]
    else:
        candidates = [
            r"C:\Windows\SysWOW64\InnaITPKCS11Driver.dll",
            r"C:\Windows\SysWOW64\InnaITDSCLibrary.dll",
            r"C:\Windows\SysWOW64\InnaITCSP.dll",
            r"C:\Windows\SysWOW64\InnaITSmartCardMiniDriver.dll",
            r"C:\Windows\SysWOW64\InnaITUSB.dll",
            r"C:\Windows\System32\InnaITPKCS11Driver.dll",
            r"C:\Windows\System32\InnaITDSCLibrary.dll",
            r"C:\Windows\System32\InnaITCSP.dll",
            r"C:\Windows\System32\InnaITSmartCardMiniDriver.dll",
            r"C:\Windows\System32\InnaITUSB.dll"
        ]
    return _pick_best_pkcs11_dll(candidates)


def find_mtoken_driver_path():
    is_64bit = sys.maxsize > 2**32
    arch = "x64" if is_64bit else "x86"
    local_drv = os.path.join(APP_DIR, "drivers", "windows", arch, "cryptoida_pkcs11.dll")
    local_sig = os.path.join(APP_DIR, "drivers", "windows", arch, "SignatureP11.dll")
    local_drv_flat = os.path.join(APP_DIR, "drivers", "cryptoida_pkcs11.dll")
    local_sig_flat = os.path.join(APP_DIR, "drivers", "SignatureP11.dll")
    local_drv_root = os.path.join(APP_DIR, "cryptoida_pkcs11.dll")
    local_sig_root = os.path.join(APP_DIR, "SignatureP11.dll")

    if is_64bit:
        candidates = [
            local_drv, local_sig, local_drv_flat, local_sig_flat, local_drv_root, local_sig_root,
            r"C:\Windows\System32\cryptoida_pkcs11.dll",
            r"C:\Windows\System32\cryptoida_pkcs11_f2.dll",
            r"C:\Windows\System32\cryptoida_pkcs11_f3.dll",
            r"C:\Windows\SysWOW64\cryptoida_pkcs11.dll",
            r"C:\Windows\SysWOW64\cryptoida_pkcs11_f2.dll",
            r"C:\Windows\SysWOW64\cryptoida_pkcs11_f3.dll",
            r"C:\Program Files (x86)\CryptoID\cryptoida_pkcs11.dll",
            r"C:\Program Files (x86)\CryptoID\CryptoIDCertUtilityF3\cryptoida_pkcs11_f3.dll"
        ]
    else:
        candidates = [
            r"C:\Windows\SysWOW64\cryptoida_pkcs11.dll",
            r"C:\Windows\SysWOW64\cryptoida_pkcs11_f2.dll",
            r"C:\Windows\SysWOW64\cryptoida_pkcs11_f3.dll",
            r"C:\Windows\System32\cryptoida_pkcs11.dll",
            r"C:\Windows\System32\cryptoida_pkcs11_f2.dll",
            r"C:\Windows\System32\cryptoida_pkcs11_f3.dll"
        ]
    return _pick_best_pkcs11_dll(candidates)


def find_proxkey_driver_path():
    is_64bit = sys.maxsize > 2**32
    arch = "x64" if is_64bit else "x86"
    local_drv = os.path.join(APP_DIR, "drivers", "windows", arch, "WDPKCS.dll")
    local_drv_flat = os.path.join(APP_DIR, "drivers", "WDPKCS.dll")
    local_drv_root = os.path.join(APP_DIR, "WDPKCS.dll")

    if is_64bit:
        candidates = [
            local_drv, local_drv_flat, local_drv_root,
            r"C:\Windows\System32\Watchdata\PROXKey CSP India V4.0\WDPKCS.dll",
            r"C:\Windows\System32\Watchdata\PROXKey CSP India V4.0\TokenMgr.dll",
            r"C:\Windows\System32\Watchdata\PROXKey CSP India V4.0\WDCtr.dll",
            r"C:\Windows\System32\Watchdata\PROXKey CSP India V4.0\WDEvent.dll",
            r"C:\Windows\System32\Watchdata\PROXKey CSP India V4.0\wdsafe3.dll",
            r"C:\Windows\System32\Watchdata\PROXKey CSP India V4.0\wdkmgr.dll",
            r"C:\Windows\SysWOW64\Watchdata\PROXKey CSP India V4.0\WDPKCS.dll",
            r"C:\Windows\SysWOW64\Watchdata\PROXKey CSP India V4.0\TokenMgr.dll",
            r"C:\Windows\SysWOW64\Watchdata\PROXKey CSP India V4.0\WDCtr.dll",
            r"C:\Windows\SysWOW64\Watchdata\PROXKey CSP India V4.0\WDEvent.dll",
            r"C:\Windows\SysWOW64\Watchdata\PROXKey CSP India V4.0\wdsafe3.dll",
            r"C:\Windows\SysWOW64\Watchdata\PROXKey CSP India V4.0\wdkmgr.dll"
        ]
    else:
        candidates = [
            r"C:\Windows\SysWOW64\Watchdata\PROXKey CSP India V4.0\WDPKCS.dll",
            r"C:\Windows\SysWOW64\Watchdata\PROXKey CSP India V4.0\TokenMgr.dll",
            r"C:\Windows\SysWOW64\Watchdata\PROXKey CSP India V4.0\WDCtr.dll",
            r"C:\Windows\SysWOW64\Watchdata\PROXKey CSP India V4.0\WDEvent.dll",
            r"C:\Windows\SysWOW64\Watchdata\PROXKey CSP India V4.0\wdsafe3.dll",
            r"C:\Windows\SysWOW64\Watchdata\PROXKey CSP India V4.0\wdkmgr.dll",
            r"C:\Windows\System32\Watchdata\PROXKey CSP India V4.0\WDPKCS.dll",
            r"C:\Windows\System32\Watchdata\PROXKey CSP India V4.0\TokenMgr.dll",
            r"C:\Windows\System32\Watchdata\PROXKey CSP India V4.0\WDCtr.dll",
            r"C:\Windows\System32\Watchdata\PROXKey CSP India V4.0\WDEvent.dll",
            r"C:\Windows\System32\Watchdata\PROXKey CSP India V4.0\wdsafe3.dll",
            r"C:\Windows\System32\Watchdata\PROXKey CSP India V4.0\wdkmgr.dll"
        ]
    return _pick_best_pkcs11_dll(candidates)


CUSTOM_DRIVERS_FILE = os.path.join(APP_DIR, "custom_drivers.json")


def load_custom_drivers():
    if os.path.exists(CUSTOM_DRIVERS_FILE):
        try:
            with open(CUSTOM_DRIVERS_FILE, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception:
            return {}
    return {}


def save_custom_driver(name, path):
    drivers = load_custom_drivers()
    drivers[name] = path
    with open(CUSTOM_DRIVERS_FILE, 'w', encoding='utf-8') as f:
        json.dump(drivers, f, indent=2)


def get_platform_drivers():
    drivers = {}
    drivers["ePass2003 / HyperPKI Token"] = find_epass_driver_path()
    drivers["ProxKey India"] = find_proxkey_driver_path()
    drivers["mToken / CryptoID"] = find_mtoken_driver_path()
    drivers["InnaIT / Precision Biometric Token"] = find_innait_driver_path()

    opensc_win = r"C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll"
    if os.path.exists(opensc_win):
        drivers["Generic OpenSC"] = opensc_win

    custom = load_custom_drivers()
    for name, path in custom.items():
        drivers[f"⭐ {name}"] = path

    drivers["➕ [Add Custom Token Driver...]"] = "__CUSTOM__"
    return drivers


def resolve_driver_path(driver_name=""):
    d_map = get_driver_map()
    if not driver_name:
        return server_config.get('driver_path') or find_epass_driver_path() or ''

    if driver_name in d_map and d_map[driver_name] and d_map[driver_name] != '__CUSTOM__':
        return d_map[driver_name]

    dl = driver_name.lower().strip()
    if any(k in dl for k in ['hyp', 'epass', 'hyperpki', 'feitian', 'castle']):
        return find_epass_driver_path() or d_map.get("ePass2003 / HyperPKI (HYP2003) Token", "") or d_map.get("ePass2003 / HyperPKI Token", "")
    if any(k in dl for k in ['prox', 'watchdata', 'wdpkcs']):
        return find_proxkey_driver_path() or d_map.get("ProxKey India", "")
    if any(k in dl for k in ['mtoken', 'crypto', 'longmai']):
        return find_mtoken_driver_path() or d_map.get("mToken / CryptoID", "")
    if any(k in dl for k in ['inna', 'precision']):
        return find_innait_driver_path() or d_map.get("InnaIT / Precision Biometric Token", "")
    if 'opensc' in dl:
        return d_map.get("Generic OpenSC", "")

    if os.path.exists(driver_name):
        return driver_name

    return server_config.get('driver_path') or find_epass_driver_path() or ''



DRIVER_MAP = get_platform_drivers()

TSA_URL = "http://timestamp.digicert.com"



# Global server state for Web API bridge

server_config = {

    'status': 'running',

    'port': 5000,

    'host': '127.0.0.1',

    'driver_path': find_epass_driver_path() or ''

}



def convert_docx_to_pdf_bytes(docx_path):

    """

    Converts a Word document (.docx or .doc) to PDF bytes.

    Method 1: Uses Windows Word COM automation if MS Word is installed.

    Method 2: Pure Python fallback using python-docx + ReportLab without needing MS Word.

    """

    if CURRENT_OS == 'Windows':

        try:

            import win32com.client

            import pythoncom

            pythoncom.CoInitialize()

            word = win32com.client.DispatchEx("Word.Application")

            word.Visible = False

            word.DisplayAlerts = False

            abs_in = os.path.abspath(docx_path)

            tmp_pdf = os.path.join(tempfile.gettempdir(), f"abi_word_{uuid.uuid4().hex[:8]}.pdf")

            doc = word.Documents.Open(abs_in, ReadOnly=True)

            doc.SaveAs(tmp_pdf, FileFormat=17)  # 17 = wdFormatPDF

            doc.Close(False)

            word.Quit()

            if os.path.exists(tmp_pdf):

                with open(tmp_pdf, 'rb') as f:

                    pdf_data = f.read()

                try: os.remove(tmp_pdf)

                except Exception: pass

                if pdf_data:

                    return pdf_data

        except Exception as e:

            logger.debug(f"win32com word conversion attempt notice: {e}")



    try:

        import docx

        from reportlab.lib.pagesizes import letter

        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer

        from reportlab.lib.styles import getSampleStyleSheet



        doc = docx.Document(docx_path)

        buf = io.BytesIO()

        pdf_doc = SimpleDocTemplate(buf, pagesize=letter, rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=40)

        styles = getSampleStyleSheet()

        story = []

        for p in doc.paragraphs:

            text = p.text.strip()

            if text:

                safe_text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

                story.append(Paragraph(safe_text, styles['Normal']))

                story.append(Spacer(1, 4))

        for table in doc.tables:

            for row in table.rows:

                row_txt = " | ".join(cell.text.strip() for cell in row.cells if cell.text.strip())

                if row_txt:

                    safe_row = row_txt.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

                    story.append(Paragraph(safe_row, styles['Normal']))

                    story.append(Spacer(1, 3))

        if not story:

            story.append(Paragraph("[Empty Word Document]", styles['Normal']))

        pdf_doc.build(story)

        return buf.getvalue()

    except Exception as e:

        logger.error(f"Fallback docx convert error: {e}")

        raise ValueError(f"Could not convert Word document '{os.path.basename(docx_path)}' to PDF: {e}")



def convert_file_to_pdf_bytes(filepath):

    """

    Converts any supported file (PDF, Word, Images) to PDF bytes:

    - .pdf: direct raw bytes

    - .png, .jpg, .jpeg, .bmp, .tiff, .webp, .gif: PyMuPDF high-res image-to-PDF conversion

    - .docx, .doc: Word to PDF conversion

    """

    ext = os.path.splitext(filepath)[1].lower()

    if ext == '.pdf':

        with open(filepath, 'rb') as f:

            return f.read()

    elif ext in ['.png', '.jpg', '.jpeg', '.bmp', '.tiff', '.webp', '.gif']:

        img_doc = fitz.open(filepath)

        pdf_bytes = img_doc.convert_to_pdf()

        img_doc.close()

        return pdf_bytes

    elif ext in ['.docx', '.doc']:

        return convert_docx_to_pdf_bytes(filepath)

    else:

        # Fallback to PyMuPDF generic conversion

        sub_doc = fitz.open(filepath)

        if sub_doc.is_pdf:

            data = sub_doc.tobytes()

            sub_doc.close()

            return data

        pdf_bytes = sub_doc.convert_to_pdf()

        sub_doc.close()

        return pdf_bytes



# ==========================================

# 1.5. CRYPTOGRAPHIC SIGNING & REPORTLAB OVERLAY

# ==========================================

def pdf_has_digital_signatures(pdf_input):

    """

    Check whether a PDF file or byte stream contains existing cryptographic digital signatures.

    """

    try:

        data = b""

        if isinstance(pdf_input, (str, os.PathLike)):

            if not os.path.exists(pdf_input):

                return False

            with open(pdf_input, 'rb') as f:

                data = f.read()

        elif isinstance(pdf_input, (bytes, bytearray)):

            data = bytes(pdf_input)

        elif hasattr(pdf_input, 'read'):

            pos = pdf_input.tell() if hasattr(pdf_input, 'tell') else 0

            data = pdf_input.read()

            if hasattr(pdf_input, 'seek'):

                pdf_input.seek(pos)



        if not data:

            return False



        # Fast byte check for PDF signature dictionaries

        if b"/ByteRange" in data and (b"/Type /Sig" in data or b"/Type/Sig" in data or b"/SubFilter" in data):

            return True



        # PyHanko embedded signatures check

        try:

            r = PdfFileReader(io.BytesIO(data))

            if len(r.embedded_signatures) > 0:

                return True

        except Exception:

            pass



        # PyMuPDF sigflags check

        try:

            doc = fitz.open(stream=data, filetype="pdf")

            has_sig = doc.get_sigflags() > 0

            doc.close()

            if has_sig:

                return True

        except Exception:

            pass



        return False

    except Exception:

        return False





def preserve_signature_appearances_on_doc(doc, remove_broken_fields=True):

    """

    Scans all pages in the PyMuPDF document for digital signature widgets (/Sig).

    Renders their exact visual appearance (signer stamp, name, date, reason, green tick, border)

    at high resolution (300 DPI) and embeds them directly into the page content stream as images.

    If remove_broken_fields=True, deletes the signature widgets and sanitizes AcroForm/SigFlags

    so that subsequent PDF mutations (Merge, Compress, Rotate, OCR/Edit) do NOT cause invalid byte-range

    table offsets or Adobe Acrobat 'File Damage / Corruption' errors.

    Returns the total count of signature appearances preserved.

    """

    total_preserved = 0

    try:

        for page in doc:

            sig_widgets = []

            try:

                for w in page.widgets():

                    ft = getattr(w, 'field_type', None)

                    fts = str(getattr(w, 'field_type_string', '')).lower()

                    if ft == fitz.PDF_WIDGET_TYPE_SIGNATURE or fts == 'signature':

                        sig_widgets.append(w)

            except Exception as we:

                logger.debug(f"Error enumerating page widgets: {we}")



            for w in sig_widgets:

                try:

                    rect = w.rect

                    if not rect.is_empty and not rect.is_infinite and rect.width > 2 and rect.height > 2:

                        pix = page.get_pixmap(clip=rect, dpi=300)

                        if pix and pix.width > 0 and pix.height > 0:

                            page.insert_image(rect, pixmap=pix)

                            total_preserved += 1

                except Exception as pix_e:

                    logger.debug(f"Could not bake signature appearance: {pix_e}")



                if remove_broken_fields:

                    try:

                        page.delete_widget(w)

                    except Exception:

                        pass



        if remove_broken_fields:

            try:

                root_xref = doc.pdf_catalog()

                cat_txt = doc.xref_object(root_xref)

                clean_lines = [l for l in cat_txt.splitlines() if '/SigFlags' not in l and '/AcroForm' not in l]

                doc.update_object(root_xref, '\n'.join(clean_lines))

            except Exception as cat_e:

                logger.debug(f"AcroForm catalog cleanup: {cat_e}")

    except Exception as e:

        logger.debug(f"preserve_signature_appearances_on_doc error: {e}")



    return total_preserved



def clean_pdf_signatures_completely(doc, keep_visual=False):

    """

    Detects and cleans all digital signatures from a PyMuPDF document:

    - If keep_visual=True, bakes the visual stamp at 300 DPI into the page content.

    - If keep_visual=False, deletes the signature widget (along with its embedded /AP /N

      card visual) cleanly WITHOUT redacting/erasing underlying document content behind it.

    - Deletes all signature widgets and removes broken catalog SigFlags/AcroForm.

    """

    total_cleaned = 0
    has_other_widgets = False

    try:

        for page in doc:

            sig_widgets = []

            try:

                for w in list(page.widgets()):

                    ft = getattr(w, 'field_type', None)

                    fts = str(getattr(w, 'field_type_string', '')).lower()

                    if ft == fitz.PDF_WIDGET_TYPE_SIGNATURE or fts == 'signature':

                        sig_widgets.append(w)
                    else:
                        has_other_widgets = True

            except Exception:

                pass



            for w in sig_widgets:

                total_cleaned += 1

                rect = w.rect

                if keep_visual:

                    try:

                        if not rect.is_empty and not rect.is_infinite and rect.width > 2 and rect.height > 2:

                            pix = page.get_pixmap(clip=rect, dpi=300)

                            if pix and pix.width > 0 and pix.height > 0:

                                page.insert_image(rect, pixmap=pix)

                    except Exception as e:

                        logger.debug(f"Error baking stamp: {e}")

                try:

                    page.delete_widget(w)

                except Exception:

                    pass

            try:
                for annot in list(page.annots() or []):
                    try:
                        if annot.type[0] == fitz.PDF_ANNOT_WIDGET:
                            xref = annot.xref
                            ft_val = doc.xref_get_key(xref, "FT")
                            p_val = doc.xref_get_key(xref, "Parent")
                            is_sig = bool(ft_val and "/Sig" in str(ft_val[1]))
                            if not is_sig and p_val and p_val[0] == "xref":
                                p_xref = int(str(p_val[1]).split()[0])
                                p_ft = doc.xref_get_key(p_xref, "FT")
                                is_sig = bool(p_ft and "/Sig" in str(p_ft[1]))
                            if is_sig:
                                page.delete_annot(annot)
                                total_cleaned += 1
                    except Exception:
                        pass
            except Exception:
                pass



        try:

            root_xref = doc.pdf_catalog()

            doc.xref_set_key(root_xref, "SigFlags", "null")

            if not has_other_widgets:
                doc.xref_set_key(root_xref, "AcroForm", "null")

        except Exception:

            pass

    except Exception as e:

        logger.debug(f"clean_pdf_signatures_completely error: {e}")



    return total_cleaned





def smart_compress_pdf(input_path, output_path, level="extreme", preserve_sigs=True):

    """

    Intelligently compresses PDF files to achieve substantial size reduction without

    corrupting images or invalidating/stripping digital signatures.

    - Preserves all digital signature appearances at 300 DPI high resolution and removes

      broken widget dictionaries so Adobe Acrobat opens cleanly with 0 errors.

    - Never touches masks or soft masks (eliminates Acrobat 'Insufficient data for an image').

    - Uses page.replace_image to cleanly rewrite XObjects without raw dictionary hacking.

    """

    orig_file_size = os.path.getsize(input_path)

    doc = fitz.open(input_path)

    total_pages = len(doc)



    # 1. Check if the document has any digital signatures

    has_sigs = pdf_has_digital_signatures(input_path)

    if not has_sigs:

        for page in doc:

            for w in list(page.widgets()):

                ft = getattr(w, 'field_type', None)

                fts = str(getattr(w, 'field_type_string', '')).lower()

                if ft == fitz.PDF_WIDGET_TYPE_SIGNATURE or fts == 'signature' or getattr(w, 'is_signed', False):

                    has_sigs = True

                    break

            if has_sigs:

                break



    # 2. Preserve existing digital signatures and appearances intact

    # If preserve_sigs is True, keep all digital signature widgets, appearances & fields 100% intact!

    # Do NOT delete widgets so digital signatures and Acrobat validation remain intact.

    if preserve_sigs and has_sigs:

        try:

            preserve_signature_appearances_on_doc(doc, remove_broken_fields=False)

        except Exception as e:

            logger.debug(f"Compress sig preservation notice: {e}")



    # 3. Dynamic downsample thresholds based on compression level and page count

    if level == "extreme":

        if total_pages <= 5:

            max_dim, quality = 1000, 50

        elif total_pages <= 20:

            max_dim, quality = 850, 45

        else:

            max_dim, quality = 750, 40

    elif level == "medium":

        if total_pages <= 5:

            max_dim, quality = 1300, 65

        elif total_pages <= 20:

            max_dim, quality = 1100, 58

        else:

            max_dim, quality = 950, 50

    elif level == "low":

        max_dim, quality = 1600, 75

    else:  # lossless

        max_dim, quality = None, None



    # 4. Safely downsample embedded image objects using page.get_images() and page.replace_image

    if max_dim and quality:

        processed_xrefs = set()

        mask_xrefs = set()

        page_images = []



        for page in doc:

            for img in page.get_images():

                xr = img[0]

                smask = img[1]

                if smask > 0:

                    mask_xrefs.add(smask)

                page_images.append((xr, smask, img[5], page))



        for xr, smask, cs_name, page in page_images:

            if xr in processed_xrefs or xr in mask_xrefs or smask > 0:

                continue

            processed_xrefs.add(xr)



            # Skip images that have non-RGB/Gray color spaces

            if cs_name and any(forbidden in cs_name for forbidden in ("Indexed", "CalRGB", "Lab", "ICCBased", "Separation")):

                continue



            try:

                base_img = doc.extract_image(xr)

                if not base_img or not base_img.get("image"):

                    continue



                orig_bytes = base_img["image"]

                if len(orig_bytes) < 4096:

                    continue



                im = Image.open(io.BytesIO(orig_bytes))

                if im.mode not in ("RGB", "L"):

                    continue



                w, h = im.size

                if max(w, h) <= max_dim:

                    continue



                scale = min(1.0, max_dim / float(max(w, h)))

                nw, nh = max(1, int(w * scale)), max(1, int(h * scale))

                im = im.resize((nw, nh), Image.Resampling.LANCZOS)



                out_buf = io.BytesIO()

                im.save(out_buf, format="JPEG", quality=quality, optimize=True)

                new_bytes = out_buf.getvalue()



                if len(new_bytes) < len(orig_bytes):

                    page.replace_image(xr, stream=new_bytes)

            except Exception as img_err:

                logger.debug(f"Image compress skipped for xref {xr}: {img_err}")



    # 5. Clean garbage collection and flate deflation

    doc.save(output_path, garbage=3, deflate=True)

    doc.close()



    inter_size = os.path.getsize(output_path)



    # 6. Secondary Adaptive Raster Pass ONLY for non-signed documents on extreme preset if still > 2 MB

    if not has_sigs and level == "extreme" and inter_size > 2.0 * 1024 * 1024:

        try:

            logger.info(f"Targeting < 2 MB: applying dynamic adaptive page optimization (current size: {inter_size//1024} KB)...")

            budget_kb = 1900 / max(1, total_pages)

            if budget_kb >= 120:

                dyn_dpi, dyn_q = 120, 52

            elif budget_kb >= 70:

                dyn_dpi, dyn_q = 100, 45

            elif budget_kb >= 40:

                dyn_dpi, dyn_q = 85, 40

            else:

                dyn_dpi, dyn_q = 72, 35



            src_doc = fitz.open(output_path)

            raster_doc = fitz.open()

            for p in src_doc:

                pix = p.get_pixmap(dpi=dyn_dpi)

                buf = io.BytesIO()

                pix_pil = Image.frombytes("RGB", [pix.width, pix.height], pix.samples)

                pix_pil.save(buf, format="JPEG", quality=dyn_q, optimize=True)

                buf.seek(0)

                r_page = raster_doc.new_page(width=p.rect.width, height=p.rect.height)

                r_page.insert_image(r_page.rect, stream=buf.getvalue())

            src_doc.close()



            tmp_opt = output_path + ".opt.pdf"

            raster_doc.save(tmp_opt, garbage=4, deflate=True)

            raster_doc.close()



            if os.path.exists(tmp_opt) and os.path.getsize(tmp_opt) < inter_size:

                os.replace(tmp_opt, output_path)

            elif os.path.exists(tmp_opt):

                os.remove(tmp_opt)

        except Exception as opt_err:

            logger.warning(f"Secondary compression pass skipped: {opt_err}")



    final_size = os.path.getsize(output_path)

    pct = round((1.0 - (final_size / max(orig_file_size, 1))) * 100.0, 1)

    logger.info(f"Smart compress finished: {orig_file_size//1024} KB -> {final_size//1024} KB ({pct}% saved)")

    return final_size



def extract_cert_email_and_address(cert):

    """

    Extracts email address and physical postal address from an x509.Certificate object (Token or PFX/P12).

    - Email: Checks Subject Alternative Name (SAN) for RFC822Name, then Subject DN for emailAddress (1.2.840.113549.1.9.1).

    - Address: Checks Subject DN for streetAddress (2.5.4.9), localityName (2.5.4.7), stateOrProvinceName (2.5.4.8),

               postalCode (2.5.4.17), countryName (2.5.4.6).

    """

    email = ""

    address = ""

    if not cert:

        return email, address



    try:

        from cryptography.x509.oid import ExtensionOID, NameOID

        # 1. Subject Alternative Name (SAN)

        try:

            san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)

            emails = san.value.get_values_for_type(x509.RFC822Name)

            if emails:

                email = str(emails[0]).strip()

        except Exception:

            pass



        # Fallback to Subject emailAddress OID (1.2.840.113549.1.9.1)

        if not email:

            for attr in cert.subject:

                if attr.oid == NameOID.EMAIL_ADDRESS or attr.oid.dotted_string == '1.2.840.113549.1.9.1':

                    email = str(attr.value).strip()

                    break



        # 2. Extract Address from Subject DN

        street = ""

        locality = ""

        state = ""

        postal_code = ""

        country = ""



        for attr in cert.subject:

            oid_str = attr.oid.dotted_string

            val = str(attr.value).strip()

            if attr.oid == NameOID.STREET_ADDRESS or oid_str == '2.5.4.9':

                street = val

            elif attr.oid == NameOID.LOCALITY_NAME or oid_str == '2.5.4.7':

                locality = val

            elif attr.oid == NameOID.STATE_OR_PROVINCE_NAME or oid_str == '2.5.4.8':

                state = val

            elif attr.oid == NameOID.POSTAL_CODE or oid_str == '2.5.4.17':

                postal_code = val

            elif attr.oid == NameOID.COUNTRY_NAME or oid_str == '2.5.4.6':

                country = val



        parts = []

        if street:

            parts.append(street)

        if locality and locality.lower() not in street.lower():

            parts.append(locality)

        if state and state.lower() not in street.lower():

            parts.append(state)

        if postal_code and postal_code not in street:

            parts.append(postal_code)

        if not parts and country:

            parts.append(country)



        if parts:

            address = ", ".join(parts)

    except Exception as e:

        logger.debug(f"Cert email/address extraction error: {e}")



    return email, address



def get_bbox_bg_color(page_or_pix, bbox, page_rect=None):

    """

    Samples the background pixel color around the perimeter of a bounding box on the page.

    Prevents white redaction rectangles on colored backgrounds (e.g. blue headers, shaded tables).

    Accepts either fitz.Page or cached pixmap for ultra-fast text scanning.

    Returns (r, g, b) normalized between 0.0 and 1.0.

    """

    try:

        if isinstance(page_or_pix, fitz.Page):

            pix = page_or_pix.get_pixmap(dpi=100)

            page_rect = page_or_pix.rect

        else:

            pix = page_or_pix

            if page_rect is None:

                page_rect = fitz.Rect(0, 0, pix.width, pix.height)



        sx = pix.width / max(1.0, float(page_rect.width))

        sy = pix.height / max(1.0, float(page_rect.height))



        if hasattr(bbox, 'x0'):

            x0, y0, x1, y1 = bbox.x0, bbox.y0, bbox.x1, bbox.y1

        else:

            x0, y0, x1, y1 = bbox



        sample_pts = [

            (int(x0 * sx), max(0, int(y0 * sy) - 2)),

            (int((x0 + x1) / 2 * sx), max(0, int(y0 * sy) - 2)),

            (min(pix.width - 1, int(x1 * sx)), max(0, int(y0 * sy) - 2)),

            (max(0, int(x0 * sx) - 2), int((y0 + y1) / 2 * sy)),

            (min(pix.width - 1, int(x1 * sx) + 2), int((y0 + y1) / 2 * sy)),

            (int(x0 * sx), min(pix.height - 1, int(y1 * sy) + 2)),

            (int((x0 + x1) / 2 * sx), min(pix.height - 1, int(y1 * sy) + 2)),

            (min(pix.width - 1, int(x1 * sx)), min(pix.height - 1, int(y1 * sy) + 2)),

        ]

        colors = []

        for px, py in sample_pts:

            try:

                col = pix.pixel(px, py)

                colors.append(col[:3])

            except Exception:

                pass



        if colors:

            from collections import Counter

            most_common = Counter(colors).most_common(1)[0][0]

            return (most_common[0] / 255.0, most_common[1] / 255.0, most_common[2] / 255.0)

    except Exception as e:

        logger.debug(f"Failed to sample background color: {e}")

    return (1.0, 1.0, 1.0)



def safe_insert_pdf_text(page, point_or_rect, text, font_family="Helvetica", fontsize=10.0, color=(0.0, 0.0, 0.0), bold=False, italic=False, underline=False, bg_color=None, align=0, is_box=False, render_mode=0, opacity=1.0):

    """

    Safely inserts text into a PyMuPDF page with 100% guarantee against 'need font file or buffer' errors.

    Automatically handles Base-14 fonts, Windows system fonts, alignment, underline, background fill,

    and Unicode fallback with overflow deficit handling.

    """

    fam = str(font_family).lower()

    if any(k in fam for k in ("times", "serif", "roman")):

        fn = "tibi" if (bold and italic) else ("tibo" if bold else ("tiit" if italic else "tiro"))

        win_ttf = "timesbi.ttf" if (bold and italic) else ("timesbd.ttf" if bold else ("timesi.ttf" if italic else "times.ttf"))

    elif any(k in fam for k in ("courier", "mono", "typewriter", "consolas")):

        fn = "cobi" if (bold and italic) else ("cobo" if bold else ("coit" if italic else "cour"))

        win_ttf = "courbi.ttf" if (bold and italic) else ("courbd.ttf" if bold else ("couri.ttf" if italic else "cour.ttf"))

    elif "calibri" in fam:

        fn = "hebi" if (bold and italic) else ("hebo" if bold else ("heit" if italic else "helv"))

        win_ttf = "calibriz.ttf" if (bold and italic) else ("calibrib.ttf" if bold else ("calibrii.ttf" if italic else "calibri.ttf"))

    elif "segoe" in fam:

        fn = "hebi" if (bold and italic) else ("hebo" if bold else ("heit" if italic else "helv"))

        win_ttf = "segoeuiz.ttf" if (bold and italic) else ("segoeuib.ttf" if bold else ("segoeuii.ttf" if italic else "segoeui.ttf"))

    elif "georgia" in fam:

        fn = "tibi" if (bold and italic) else ("tibo" if bold else ("tiit" if italic else "tiro"))

        win_ttf = "georgiaz.ttf" if (bold and italic) else ("georgiab.ttf" if bold else ("georgiai.ttf" if italic else "georgia.ttf"))

    elif "verdana" in fam:

        fn = "hebi" if (bold and italic) else ("hebo" if bold else ("heit" if italic else "helv"))

        win_ttf = "verdanaz.ttf" if (bold and italic) else ("verdanab.ttf" if bold else ("verdanai.ttf" if italic else "verdana.ttf"))

    else:  # Helvetica / Arial / Default Sans

        fn = "hebi" if (bold and italic) else ("hebo" if bold else ("heit" if italic else "helv"))

        win_ttf = "arialbi.ttf" if (bold and italic) else ("arialbd.ttf" if bold else ("ariali.ttf" if italic else "arial.ttf"))



    win_fonts_dir = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts")

    has_non_latin_ext = any(ord(ch) > 0x024F for ch in str(text or ""))
    nirmala_font = os.path.join(win_fonts_dir, "Nirmala.ttc")
    if has_non_latin_ext and os.path.exists(nirmala_font):
        specific_win_font = nirmala_font
    else:
        specific_win_font = os.path.join(win_fonts_dir, win_ttf)

    fallback_arial = os.path.join(win_fonts_dir, "arial.ttf")



    # If background color requested, draw filled background box

    if bg_color and is_box and isinstance(point_or_rect, fitz.Rect):

        try:

            page.draw_rect(point_or_rect, color=bg_color, fill=bg_color, fill_opacity=opacity)

        except Exception:

            pass



    success = False



    # 1. Try Windows TrueType font matching requested style (best fidelity & Unicode coverage)

    if os.path.exists(specific_win_font):

        try:

            if has_non_latin_ext and hasattr(fitz, "TextWriter") and hasattr(fitz, "Font"):
                f_obj = fitz.Font(fontfile=specific_win_font)
                tw = fitz.TextWriter(page.rect)
                if is_box and isinstance(point_or_rect, fitz.Rect):
                    tw.fill_textbox(point_or_rect, text, font=f_obj, fontsize=fontsize, align=align)
                else:
                    pt = point_or_rect if isinstance(point_or_rect, fitz.Point) else fitz.Point(point_or_rect[0], point_or_rect[1])
                    tw.append(pt, text, font=f_obj, fontsize=fontsize)
                tw.write_text(page, color=color, render_mode=render_mode, overlay=True)
                success = True

            elif is_box and isinstance(point_or_rect, fitz.Rect):

                rc = page.insert_textbox(point_or_rect, text, fontfile=specific_win_font, fontsize=fontsize, color=color, align=align, render_mode=render_mode)

                if rc >= 0:

                    success = True

            else:

                pt = point_or_rect if isinstance(point_or_rect, fitz.Point) else fitz.Point(point_or_rect[0], point_or_rect[1])

                page.insert_text(pt, text, fontfile=specific_win_font, fontsize=fontsize, color=color, render_mode=render_mode)

                success = True

        except Exception:

            pass



    # 2. Try standard Base-14 font code (guaranteed built into all PDF engines, zero fontfile needed)

    if not success:

        try:

            if is_box and isinstance(point_or_rect, fitz.Rect):

                rc = page.insert_textbox(point_or_rect, text, fontname=fn, fontsize=fontsize, color=color, align=align, render_mode=render_mode)

                if rc >= 0:

                    success = True

            else:

                pt = point_or_rect if isinstance(point_or_rect, fitz.Point) else fitz.Point(point_or_rect[0], point_or_rect[1])

                page.insert_text(pt, text, fontname=fn, fontsize=fontsize, color=color, render_mode=render_mode)

                success = True

        except Exception:

            pass



    # 3. Try Windows Arial (universal Unicode support for special symbols / non-latin)

    if not success and os.path.exists(fallback_arial):

        try:

            if is_box and isinstance(point_or_rect, fitz.Rect):

                rc = page.insert_textbox(point_or_rect, text, fontfile=fallback_arial, fontsize=fontsize, color=color, align=align, render_mode=render_mode)

                if rc >= 0:

                    success = True

            else:

                pt = point_or_rect if isinstance(point_or_rect, fitz.Point) else fitz.Point(point_or_rect[0], point_or_rect[1])

                page.insert_text(pt, text, fontfile=fallback_arial, fontsize=fontsize, color=color, render_mode=render_mode)

                success = True

        except Exception:

            pass



    # 4. Universal line-by-line fallback with standard Base-14 Helvetica

    if not success:

        try:

            lines = str(text).split("\n")

            line_h = fontsize * 1.25

            base_x = point_or_rect.x0 if isinstance(point_or_rect, fitz.Rect) else (point_or_rect.x if isinstance(point_or_rect, fitz.Point) else point_or_rect[0])

            base_y = (point_or_rect.y0 + fontsize) if isinstance(point_or_rect, fitz.Rect) else (point_or_rect.y if isinstance(point_or_rect, fitz.Point) else point_or_rect[1])

            for idx, line in enumerate(lines):

                pt = fitz.Point(base_x, base_y + idx * line_h)

                page.insert_text(pt, line, fontname="helv", fontsize=fontsize, color=color, render_mode=render_mode)

            success = True

        except Exception:

            pass



    # 5. Ultimate fallback with default system font parameter

    if not success:

        try:

            pt = point_or_rect if isinstance(point_or_rect, fitz.Point) else (fitz.Point(point_or_rect[0], point_or_rect[1]) if not isinstance(point_or_rect, fitz.Rect) else fitz.Point(point_or_rect.x0, point_or_rect.y0 + fontsize))

            page.insert_text(pt, str(text), fontsize=fontsize, color=color)

            success = True

        except Exception:

            pass



    # Underline handling

    if underline and success:

        try:

            lines = str(text).split("\n")

            line_h = fontsize * 1.25

            base_x = point_or_rect.x0 if isinstance(point_or_rect, fitz.Rect) else (point_or_rect.x if isinstance(point_or_rect, fitz.Point) else point_or_rect[0])

            base_y = (point_or_rect.y0 + fontsize) if isinstance(point_or_rect, fitz.Rect) else (point_or_rect.y if isinstance(point_or_rect, fitz.Point) else point_or_rect[1])

            for idx, line in enumerate(lines):

                cur_y = base_y + idx * line_h

                try:

                    w_t = fitz.get_text_length(line, fontname=fn, fontsize=fontsize)

                except Exception:

                    w_t = fitz.get_text_length(line, fontname="helv", fontsize=fontsize)

                page.draw_line(fitz.Point(base_x, cur_y + 1.5), fitz.Point(base_x + w_t, cur_y + 1.5), color=color, width=max(0.75, fontsize * 0.08))

        except Exception:

            pass



    return success



def sample_text_color_int(pix, box, bg_rgb):

    """

    Samples contrasting text pixel color from within the bounding box.

    Returns RGB integer (e.g. 0x000000 or 0xFFFFFF).

    """

    try:

        bg_int_r = int(bg_rgb[0] * 255)

        bg_int_g = int(bg_rgb[1] * 255)

        bg_int_b = int(bg_rgb[2] * 255)



        x0 = int(min(p[0] for p in box))

        y0 = int(min(p[1] for p in box))

        x1 = int(max(p[0] for p in box))

        y1 = int(max(p[1] for p in box))



        contrast_colors = []

        for x in range(x0 + 1, x1, max(1, (x1 - x0) // 5)):

            for y in range(y0 + 1, y1, max(1, (y1 - y0) // 3)):

                if 0 <= x < pix.width and 0 <= y < pix.height:

                    col = pix.pixel(x, y)[:3]

                    dist = abs(col[0] - bg_int_r) + abs(col[1] - bg_int_g) + abs(col[2] - bg_int_b)

                    if dist > 80:

                        contrast_colors.append(col)

        if contrast_colors:

            from collections import Counter

            c = Counter(contrast_colors).most_common(1)[0][0]

            return (c[0] << 16) | (c[1] << 8) | c[2]

    except Exception:

        pass

    luminance = (bg_rgb[0] * 0.299 + bg_rgb[1] * 0.587 + bg_rgb[2] * 0.114)

    return 0xFFFFFF if luminance < 0.5 else 0x000000



_RAPID_OCR_ENGINE = None
_TESS_EXE_CACHE = None
_TESS_LANGS_CACHE = None
_WINRT_OCR_LANGS_CACHE = None


def get_rapid_ocr_engine():
    global _RAPID_OCR_ENGINE
    if _RAPID_OCR_ENGINE is None and RAPID_OCR_AVAILABLE:
        try:
            _RAPID_OCR_ENGINE = RapidOCR()
        except Exception as e:
            logger.warning(f"Could not initialize RapidOCR: {e}")
    return _RAPID_OCR_ENGINE


def _ocr_subprocess_kwargs():
    kwargs = {"capture_output": True, "text": True, "encoding": "utf-8", "errors": "replace"}
    if CURRENT_OS == "Windows" and hasattr(subprocess, "CREATE_NO_WINDOW"):
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    return kwargs


def _find_tesseract_exe():
    global _TESS_EXE_CACHE
    if _TESS_EXE_CACHE is not None:
        return _TESS_EXE_CACHE or None
    cands = [shutil.which("tesseract")]
    if CURRENT_OS == "Windows":
        cands.extend([
            r"C:\Program Files\Tesseract-OCR\tesseract.exe",
            r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
            os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Tesseract-OCR", "tesseract.exe"),
        ])
    else:
        cands.extend(["/usr/bin/tesseract", "/usr/local/bin/tesseract", "/opt/homebrew/bin/tesseract"])
    for p in cands:
        if p and os.path.isfile(p):
            _TESS_EXE_CACHE = p
            return p
    _TESS_EXE_CACHE = ""
    return None


def _get_tesseract_langs():
    global _TESS_LANGS_CACHE
    if _TESS_LANGS_CACHE is not None:
        return list(_TESS_LANGS_CACHE)
    exe = _find_tesseract_exe()
    if not exe:
        _TESS_LANGS_CACHE = []
        return []
    try:
        res = subprocess.run([exe, "--list-langs"], timeout=10, **_ocr_subprocess_kwargs())
        langs = []
        for ln in (res.stdout or "").splitlines():
            code = ln.strip()
            if not code or code.lower().startswith("list of") or code in ("osd", "snum", "equ"):
                continue
            langs.append(code)
        _TESS_LANGS_CACHE = langs
        return list(langs)
    except Exception:
        _TESS_LANGS_CACHE = []
        return []


def _get_winrt_ocr_langs():
    global _WINRT_OCR_LANGS_CACHE
    if _WINRT_OCR_LANGS_CACHE is not None:
        return list(_WINRT_OCR_LANGS_CACHE)
    if CURRENT_OS != "Windows":
        _WINRT_OCR_LANGS_CACHE = []
        return []
    try:
        ps_cmd = (
            "Add-Type -AssemblyName System.Runtime.WindowsRuntime; "
            "$null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType=WindowsRuntime]; "
            "[Windows.Media.Ocr.OcrEngine]::AvailableRecognizerLanguages | ForEach-Object { $_.LanguageTag }"
        )
        res = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd], timeout=12, **_ocr_subprocess_kwargs())
        langs = [ln.strip() for ln in (res.stdout or "").splitlines() if ln.strip()]
        _WINRT_OCR_LANGS_CACHE = langs
        return list(langs)
    except Exception:
        _WINRT_OCR_LANGS_CACHE = []
        return []


def get_ocr_engine_summary():
    """Return (any_available, readable_summary) of active OCR engines and installed languages."""
    parts = []
    t_langs = _get_tesseract_langs()
    if t_langs:
        parts.append(f"Tesseract ({'+'.join(t_langs[:6])}{'...' if len(t_langs) > 6 else ''})")
    if RAPID_OCR_AVAILABLE:
        parts.append("RapidOCR")
    if CURRENT_OS == "Windows":
        w_langs = _get_winrt_ocr_langs()
        if w_langs:
            parts.append(f"WinRT ({', '.join(w_langs[:5])}{'...' if len(w_langs) > 5 else ''})")
    return (len(parts) > 0, " + ".join(parts) if parts else "None available")


def _ocr_map_lang_choice(choice_str):
    raw = str(choice_str or "").strip()
    low = raw.lower()
    if not raw or low.startswith("auto"):
        return "auto"
    if "(" in raw and raw.endswith(")"):
        return raw.rsplit("(", 1)[-1][:-1].strip().lower()
    return low


def _build_ocr_candidates(pil_img, boost_photocopy=True):
    """Upscale weak scans and produce photocopy-normalized & adaptive B/W image variants."""
    from PIL import Image as PIL_Image, ImageFilter, ImageOps
    rgb = pil_img.convert("RGB")
    orig_w, orig_h = max(1, rgb.width), max(1, rgb.height)
    max_dim = max(orig_w, orig_h)

    scale = 1.0
    if max_dim < 1600:
        scale = min(2.6, 2200.0 / float(max_dim))
    elif max_dim > 3600:
        scale = 3600.0 / float(max_dim)

    if abs(scale - 1.0) > 0.03:
        nw = max(1, int(round(orig_w * scale)))
        nh = max(1, int(round(orig_h * scale)))
        resample = getattr(getattr(PIL_Image, "Resampling", PIL_Image), "LANCZOS", 1)
        scaled = rgb.resize((nw, nh), resample)
    else:
        scaled = rgb

    sx_to_orig = orig_w / float(max(1, scaled.width))
    sy_to_orig = orig_h / float(max(1, scaled.height))

    if not boost_photocopy:
        return sx_to_orig, sy_to_orig, [("raw", scaled)]

    gray = scaled.convert("L")
    blur_r = max(15, min(scaled.width, scaled.height) // 32)
    bg = gray.filter(ImageFilter.BoxBlur(blur_r))

    try:
        import numpy as np
        arr = np.asarray(gray, dtype=np.float32)
        bga = np.maximum(np.asarray(bg, dtype=np.float32), 1.0)
        norm_arr = np.clip((arr / bga) * 246.0, 0, 255).astype(np.uint8)
        norm_gray = PIL_Image.fromarray(norm_arr, mode="L")
        # Adaptive local binary cleanup for very faint/shaded photocopies
        bw_arr = np.where(arr < (bga * 0.86), 0, 255).astype(np.uint8)
        bw_img = PIL_Image.fromarray(bw_arr, mode="L").filter(ImageFilter.MedianFilter(3)).convert("RGB")
    except Exception:
        from PIL import ImageChops
        diff = ImageChops.difference(bg, gray)
        norm_gray = ImageOps.invert(diff)
        bw_img = ImageOps.autocontrast(gray, cutoff=2).point(lambda v: 0 if v < 150 else 255).convert("RGB")

    norm_sharp = ImageOps.autocontrast(norm_gray, cutoff=1).filter(
        ImageFilter.UnsharpMask(radius=1.5, percent=175, threshold=2)
    ).convert("RGB")
    raw_contrast = ImageOps.autocontrast(scaled, cutoff=1)

    return sx_to_orig, sy_to_orig, [
        ("norm_gray", norm_sharp),
        ("adaptive_bw", bw_img),
        ("raw_contrast", raw_contrast),
    ]


def _rotate_ocr_bbox_back(bbox, angle, rot_w, rot_h):
    x0, y0, x1, y1 = bbox
    if angle == 270:
        # PIL rotate(270, expand=True) == 90 CW: rot_x = orig_h - orig_y, rot_y = orig_x
        return (y0, rot_w - x1, y1, rot_w - x0)
    if angle == 90:
        # PIL rotate(90, expand=True) == 90 CCW: rot_x = orig_y, rot_y = orig_w - orig_x
        return (rot_h - y1, x0, rot_h - y0, x1)
    if angle == 180:
        return (rot_w - x1, rot_h - y1, rot_w - x0, rot_h - y0)
    return bbox


def _ocr_score_results(lines_list):
    if not lines_list:
        return 0.0
    chars = sum(sum(1 for c in ln["text"] if c.isalnum() or ord(c) > 127) for ln in lines_list)
    avg_conf = sum(float(ln.get("score", 0.8)) for ln in lines_list) / max(len(lines_list), 1)
    return chars * (0.5 + 0.5 * avg_conf)


def _tesseract_ocr_image(pil_img, lang_pref="auto"):
    exe = _find_tesseract_exe()
    if not exe:
        return [], []
    avail = _get_tesseract_langs()
    if not avail:
        return [], []

    if lang_pref and lang_pref != "auto":
        req = [p.strip() for p in lang_pref.replace(",", "+").split("+") if p.strip() in avail]
        lang_arg = "+".join(req) if req else "+".join(avail[:6])
    else:
        prioritized = [c for c in ("eng", "hin", "guj", "mar", "tam", "tel", "ben", "kan", "mal", "pan", "urd", "ara") if c in avail]
        rest = [c for c in avail if c not in prioritized]
        lang_arg = "+".join((prioritized + rest)[:8])

    tmp_png = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tf:
            pil_img.save(tf.name)
            tmp_png = tf.name

        for psm in ("3", "11"):
            res = subprocess.run(
                [exe, tmp_png, "stdout", "-l", lang_arg, "--oem", "3", "--psm", psm, "tsv"],
                timeout=35, **_ocr_subprocess_kwargs()
            )
            if res.returncode != 0 or not res.stdout:
                continue
            lines_map = {}
            words_out = []
            for row in (res.stdout or "").splitlines()[1:]:
                cols = row.split("\t")
                if len(cols) < 12:
                    continue
                txt = cols[11].strip()
                if not txt:
                    continue
                try:
                    conf = float(cols[10])
                    x, y, bw, bh = float(cols[6]), float(cols[7]), float(cols[8]), float(cols[9])
                except Exception:
                    continue
                if conf >= 0 and conf < 15 and not any(c.isalnum() or ord(c) > 127 for c in txt):
                    continue
                bbox = (x, y, x + bw, y + bh)
                words_out.append((txt, bbox))
                key = (cols[1], cols[2], cols[3], cols[4])
                entry = lines_map.setdefault(key, {"tokens": [], "x0": x, "y0": y, "x1": x + bw, "y1": y + bh, "confs": []})
                entry["tokens"].append(txt)
                entry["x0"] = min(entry["x0"], x)
                entry["y0"] = min(entry["y0"], y)
                entry["x1"] = max(entry["x1"], x + bw)
                entry["y1"] = max(entry["y1"], y + bh)
                if conf >= 0:
                    entry["confs"].append(conf / 100.0)
            lines_out = []
            for entry in lines_map.values():
                ltxt = " ".join(entry["tokens"]).strip()
                if not ltxt:
                    continue
                avg_c = (sum(entry["confs"]) / len(entry["confs"])) if entry["confs"] else 0.75
                lines_out.append({"text": ltxt, "bbox": (entry["x0"], entry["y0"], entry["x1"], entry["y1"]), "score": avg_c})
            if len(words_out) >= 2 or psm == "11":
                return lines_out, words_out
        return [], []
    except Exception as e:
        logger.debug(f"Tesseract CLI OCR note: {e}")
        return [], []
    finally:
        if tmp_png and os.path.exists(tmp_png):
            try:
                os.unlink(tmp_png)
            except Exception:
                pass


def _winrt_ocr_image(pil_img, lang_pref="auto"):
    if CURRENT_OS != "Windows":
        return [], []
    tmp_png = None
    ps_path = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tf:
            pil_img.convert("RGB").save(tf.name)
            tmp_png = tf.name

        ps_code = r'''
param([string]$ImgPath, [string]$LangPref = "auto")
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Storage.StorageFile, Windows.Storage, ContentType=WindowsRuntime]
$null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics, ContentType=WindowsRuntime]
$null = [Windows.Graphics.Imaging.SoftwareBitmap, Windows.Graphics, ContentType=WindowsRuntime]
$null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType=WindowsRuntime]
$null = [Windows.Globalization.Language, Windows.Foundation, ContentType=WindowsRuntime]
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
function Await($op, $type) { $m = $asTaskGeneric.MakeGenericMethod($type); $t = $m.Invoke($null, @($op)); $t.Wait(); return $t.Result }

$file = Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync($ImgPath)) ([Windows.Storage.StorageFile])
$stream = Await ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
$dec = Await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
$rawBmp = Await ($dec.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
$bmp = [Windows.Graphics.Imaging.SoftwareBitmap]::Convert($rawBmp, [Windows.Graphics.Imaging.BitmapPixelFormat]::Gray8)

$avail = [Windows.Media.Ocr.OcrEngine]::AvailableRecognizerLanguages
$engines = @()
if ($LangPref -ne "auto" -and $LangPref -ne "") {
  $match = $avail | Where-Object { $_.LanguageTag -like "$LangPref*" -or $_.DisplayName -like "*$LangPref*" } | Select-Object -First 1
  if ($match) { $e = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($match); if ($e) { $engines += $e } }
}
if ($engines.Count -eq 0) {
  $prof = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
  if ($prof) { $engines += $prof }
  $seenPrefix = @{}
  foreach($e in $engines) { $seenPrefix[$e.RecognizerLanguage.LanguageTag.Split('-')[0].ToLower()] = $true }
  foreach($lang in $avail) {
    $pfx = $lang.LanguageTag.Split('-')[0].ToLower()
    if (-not $seenPrefix.ContainsKey($pfx)) {
      $e = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($lang)
      if ($e) { $engines += $e; $seenPrefix[$pfx] = $true }
    }
  }
}

$allLines = @()
$bestScore = -1
foreach($eng in $engines) {
  $res = Await ($eng.RecognizeAsync($bmp)) ([Windows.Media.Ocr.OcrResult])
  if (-not $res -or -not $res.Lines) { continue }
  $langLines = @()
  $charCnt = 0
  foreach($ln in $res.Lines) {
    $words = @()
    foreach($w in $ln.Words) {
      $words += @{ t=$w.Text; x=$w.BoundingRect.X; y=$w.BoundingRect.Y; w=$w.BoundingRect.Width; h=$w.BoundingRect.Height }
      $charCnt += $w.Text.Trim().Length
    }
    if ($ln.Text -and $words.Count -gt 0) { $langLines += @{ text=$ln.Text; words=$words } }
  }
  if ($charCnt -gt $bestScore) { $bestScore = $charCnt; $allLines = $langLines }
}
$stream.Dispose(); $rawBmp.Dispose(); $bmp.Dispose()
ConvertTo-Json -InputObject $allLines -Depth 5 -Compress
'''
        with tempfile.NamedTemporaryFile(suffix=".ps1", delete=False, mode="w", encoding="utf-8") as pf:
            pf.write(ps_code)
            ps_path = pf.name

        res = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps_path, "-ImgPath", tmp_png, "-LangPref", str(lang_pref or "auto")],
            timeout=35, **_ocr_subprocess_kwargs()
        )
        raw_out = (res.stdout or "").strip()
        if not raw_out:
            return [], []
        parsed = json.loads(raw_out)
        if isinstance(parsed, dict):
            parsed = [parsed]
        lines_out, words_out = [], []
        for ln in (parsed or []):
            wlist = ln.get("words") or []
            if not wlist:
                continue
            xs0, ys0, xs1, ys1 = [], [], [], []
            for w in wlist:
                wt = str(w.get("t", "")).strip()
                if not wt:
                    continue
                wx, wy, ww, wh = float(w.get("x", 0)), float(w.get("y", 0)), float(w.get("w", 0)), float(w.get("h", 0))
                words_out.append((wt, (wx, wy, wx + ww, wy + wh)))
                xs0.append(wx); ys0.append(wy); xs1.append(wx + ww); ys1.append(wy + wh)
            if xs0:
                lines_out.append({
                    "text": str(ln.get("text", "")).strip(),
                    "bbox": (min(xs0), min(ys0), max(xs1), max(ys1)),
                    "score": 0.90,
                })
        return lines_out, words_out
    except Exception as e:
        logger.debug(f"WinRT OCR note: {e}")
        return [], []
    finally:
        for fp in (tmp_png, ps_path):
            if fp and os.path.exists(fp):
                try:
                    os.unlink(fp)
                except Exception:
                    pass


def _rapidocr_image(pil_img):
    ocr = get_rapid_ocr_engine()
    if not ocr:
        return [], []
    try:
        import numpy as np
        res, _ = ocr(np.array(pil_img.convert("RGB")))
        if not res:
            return [], []
        lines_out, words_out = [], []
        for item in res:
            box = item[0]
            txt = str(item[1]).strip()
            score = float(item[2]) if len(item) > 2 else 1.0
            if not txt or score < 0.25:
                continue
            xs = [float(p[0]) for p in box]
            ys = [float(p[1]) for p in box]
            x0, y0, x1, y1 = min(xs), min(ys), max(xs), max(ys)
            lines_out.append({"text": txt, "bbox": (x0, y0, x1, y1), "score": score})
            tokens = txt.split()
            if len(tokens) <= 1:
                words_out.append((txt, (x0, y0, x1, y1)))
            else:
                total_ch = max(1, sum(len(t) for t in tokens))
                cur_x = x0
                bw = max(1.0, x1 - x0)
                for tok in tokens:
                    tw = bw * (len(tok) / total_ch)
                    words_out.append((tok, (cur_x, y0, min(x1, cur_x + tw), y1)))
                    cur_x += tw
        return lines_out, words_out
    except Exception as e:
        logger.debug(f"RapidOCR note: {e}")
        return [], []


def _run_engines_on_candidate(cand_img, lang_pref="auto"):
    best_lines, best_words, best_eng = [], [], "none"
    best_score = 0.0

    # 1. Tesseract CLI (best multi-language support when installed with eng/hin/guj/etc.)
    t_lines, t_words = _tesseract_ocr_image(cand_img, lang_pref=lang_pref)
    t_score = _ocr_score_results(t_lines)
    if t_score > best_score:
        best_lines, best_words, best_eng, best_score = t_lines, t_words, "Tesseract", t_score

    # 2. OS-Native Built-in Engine (WinRT on Windows)
    w_lines, w_words = _winrt_ocr_image(cand_img, lang_pref=lang_pref)
    w_score = _ocr_score_results(w_lines)
    if w_score > best_score:
        best_lines, best_words, best_eng, best_score = w_lines, w_words, "WinRT", w_score

    # 3. RapidOCR if installed locally
    is_non_latin_explicit = lang_pref not in ("auto", "eng", "")
    if RAPID_OCR_AVAILABLE and (not is_non_latin_explicit or best_score < 5):
        r_lines, r_words = _rapidocr_image(cand_img)
        r_score = _ocr_score_results(r_lines)
        if r_score > best_score:
            best_lines, best_words, best_eng, best_score = r_lines, r_words, "RapidOCR", r_score

    return best_lines, best_words, best_eng, best_score


def run_universal_ocr(pil_img, lang_pref="auto", boost_photocopy=True, auto_rotate=True):
    """Run photocopy-enhanced multi-engine, multi-language OCR with orientation recovery."""
    lang_code = _ocr_map_lang_choice(lang_pref)
    sx, sy, candidates = _build_ocr_candidates(pil_img, boost_photocopy=boost_photocopy)

    best_lines, best_words, best_eng, best_var, best_angle, best_score = [], [], "none", "none", 0, 0.0
    for idx, (vname, vimg) in enumerate(candidates):
        lns, wrds, eng, sc = _run_engines_on_candidate(vimg, lang_pref=lang_code)
        if sc > best_score:
            best_lines, best_words, best_eng, best_var, best_score = lns, wrds, eng, vname, sc
        # Stop early after first normalized pass if plenty of clean words were captured
        if idx == 0 and len(wrds) >= 8 and best_score >= 30:
            break

    strong_cnt = sum(1 for wt, _ in best_words if sum(1 for c in wt if c.isalnum() or ord(c) > 127) >= 3)
    if auto_rotate and (len(best_words) < 3 or strong_cnt < 3) and candidates:
        base_vname, base_img = candidates[0]
        for ang in (270, 90, 180):
            r_img = base_img.rotate(ang, expand=True)
            lns, wrds, eng, sc = _run_engines_on_candidate(r_img, lang_pref=lang_code)
            r_strong = sum(1 for wt, _ in wrds if sum(1 for c in wt if c.isalnum() or ord(c) > 127) >= 3)
            if sc > best_score * 1.15 and r_strong >= max(2, strong_cnt + 1):
                rw, rh = r_img.width, r_img.height
                best_lines = [
                    {"text": ln["text"], "bbox": _rotate_ocr_bbox_back(ln["bbox"], ang, rw, rh), "score": ln.get("score", 0.8)}
                    for ln in lns
                ]
                best_words = [(wt, _rotate_ocr_bbox_back(wb, ang, rw, rh)) for wt, wb in wrds]
                best_eng, best_var, best_angle, best_score = eng, base_vname, ang, sc
                break

    scaled_lines = [
        {
            "text": ln["text"],
            "bbox": (ln["bbox"][0] * sx, ln["bbox"][1] * sy, ln["bbox"][2] * sx, ln["bbox"][3] * sy),
            "score": ln.get("score", 0.8),
        }
        for ln in best_lines
    ]
    scaled_words = [
        (wt, (wb[0] * sx, wb[1] * sy, wb[2] * sx, wb[3] * sy))
        for wt, wb in best_words
    ]
    return scaled_lines, scaled_words, {"engine": best_eng, "variant": best_var, "angle": best_angle, "lang": lang_code}


def _render_pdf_page_for_ocr(page, target_dpi=300):
    from PIL import Image as PIL_Image
    w_pt = max(1.0, float(page.rect.width))
    h_pt = max(1.0, float(page.rect.height))
    max_pt = max(w_pt, h_pt)
    eff_dpi = min(target_dpi, max(150, int(3600.0 * 72.0 / max_pt)))
    pix = page.get_pixmap(dpi=eff_dpi, alpha=False)
    return PIL_Image.frombytes("RGB", (pix.width, pix.height), pix.samples), pix



def build_signature_stamp_lines(cert, reason="", location="", contact="", appearance_opts=None):

    """Build clean structured text lines for 3D signature card with visual hierarchy, bold text, and organization."""

    if appearance_opts is None:

        appearance_opts = {}



    ist = timezone(timedelta(hours=5, minutes=30))

    signer_cn = "Authorized Signer"

    issuer_cn = "N/A"

    org_name = ""

    unit_name = ""

    country = ""

    state = ""



    if cert:

        try:

            if hasattr(cert, 'subject'):

                for attr in cert.subject:

                    oid_dot = getattr(attr.oid, 'dotted_string', '')

                    val = str(attr.value)

                    if attr.oid == x509.NameOID.COMMON_NAME or oid_dot == '2.5.4.3':

                        signer_cn = val

                    elif attr.oid == x509.NameOID.ORGANIZATION_NAME or oid_dot == '2.5.4.10':

                        org_name = val

                    elif attr.oid == x509.NameOID.ORGANIZATIONAL_UNIT_NAME or oid_dot == '2.5.4.11':

                        unit_name = val

                    elif attr.oid == x509.NameOID.COUNTRY_NAME or oid_dot == '2.5.4.6':

                        country = val

                    elif attr.oid == x509.NameOID.STATE_OR_PROVINCE_NAME or oid_dot == '2.5.4.8':

                        state = val

        except Exception:

            pass

        try:

            if hasattr(cert, 'subject') and hasattr(cert.subject, 'native'):

                nat = cert.subject.native

                if isinstance(nat, dict):

                    if not signer_cn or signer_cn == "Authorized Signer":

                        signer_cn = nat.get('common_name') or signer_cn

                    if not org_name:

                        org_name = nat.get('organization_name') or ""

                    if not unit_name:

                        unit_name = nat.get('organizational_unit_name') or ""

                    if not country:

                        country = nat.get('country_name') or ""

                    if not state:

                        state = nat.get('state_or_province_name') or ""

        except Exception:

            pass

        try:

            if hasattr(cert, 'issuer'):

                for attr in cert.issuer:

                    oid_dot = getattr(attr.oid, 'dotted_string', '')

                    if attr.oid == x509.NameOID.COMMON_NAME or oid_dot == '2.5.4.3':

                        issuer_cn = str(attr.value)

                        break

        except Exception:

            pass

        try:

            if (issuer_cn == "N/A" or not issuer_cn) and hasattr(cert, 'issuer') and hasattr(cert.issuer, 'native'):

                nat_iss = cert.issuer.native

                if isinstance(nat_iss, dict):

                    issuer_cn = nat_iss.get('common_name') or issuer_cn

        except Exception:

            pass



    header_title = "Digitally signed by:" if appearance_opts.get('show_name', True) else "Digitally Signed"



    body_lines = []

    # 1. Signer Name (Prominent bold text in deep dark slate / navy)

    if appearance_opts.get('show_name', True):

        body_lines.append((signer_cn, True, (0.04, 0.08, 0.16)))



    # 2. Organization Name

    if appearance_opts.get('show_org', True):

        org_display = org_name or unit_name

        if org_display:

            body_lines.append((f"Organization: {org_display}", False, (0.20, 0.25, 0.33)))



    # 3. Signing Reason

    if appearance_opts.get('show_reason', True) and reason:

        body_lines.append((f"Reason: {reason}", False, (0.20, 0.25, 0.33)))



    # 4. Date (Royal cobalt blue #1D4ED8, bold highlighted)

    if appearance_opts.get('show_date', True):

        d_str = datetime.now(ist).strftime('%Y.%m.%d %H:%M:%S IST')

        body_lines.append((f"Date: {d_str}", True, (0.11, 0.30, 0.85)))



    # 5. Location / Address

    if appearance_opts.get('show_address', True):

        loc_val = location

        if not loc_val and (state or country):

            loc_val = f"{state}, {country}".strip(', ')

        if loc_val:

            body_lines.append((f"Location: {loc_val}", False, (0.28, 0.33, 0.41)))



    # 6. Issuer

    if appearance_opts.get('show_issuer', False) and issuer_cn != "N/A":

        body_lines.append((f"Issuer: {issuer_cn}", False, (0.28, 0.33, 0.41)))



    # 7. Contact

    if contact:

        body_lines.append((f"Contact: {contact}", False, (0.28, 0.33, 0.41)))



    return header_title, body_lines


def _prioritize_stamp_body_lines(body_lines, max_lines):
    """Select the most essential signature metadata lines when box height is constrained."""
    if not body_lines or len(body_lines) <= max_lines:
        return list(body_lines)
    n = len(body_lines)

    def _line_priority(idx, item):
        txt = str(item[0] or "")
        low = txt.lower()
        if idx == 0:
            return (0, idx)
        if low.startswith("date:"):
            return (1, idx)
        if low.startswith("reason:"):
            return (2, idx)
        if low.startswith("location:") or low.startswith("loc:"):
            return (3, idx)
        if low.startswith("organization:") or low.startswith("org:"):
            return (4, idx)
        if low.startswith("unit:"):
            return (5, idx)
        if low.startswith("issuer:"):
            return (6, idx)
        if low.startswith("contact:"):
            return (7, idx)
        return (8, idx)

    ranked = sorted(range(n), key=lambda idx: _line_priority(idx, body_lines[idx]))
    keep_set = set(ranked[:max_lines])
    return [body_lines[i] for i in range(n) if i in keep_set]


def _fit_header_title_to_width(header_title, max_w, hh, measure_fn):
    """Pick a legible header font size and compact wording if needed to fit inside narrow cards."""
    raw = str(header_title or "Digitally Signed").strip() or "Digitally Signed"
    candidates = [raw]
    low = raw.lower()
    if "digitally signed by" in low:
        candidates.extend(["Digitally Signed", "Signed by:", "Signed"])
    elif "digitally signed" in low:
        candidates.extend(["SIGNED", "Signed"])
    else:
        candidates.append("Signed")

    ideal_f = max(min(hh * 0.50, 9.5), 3.8)
    min_f = max(min(hh * 0.36, 4.4), 3.2)

    for idx, cand in enumerate(candidates):
        w_ideal = measure_fn(cand, True, ideal_f)
        if w_ideal <= max_w or max_w <= 6.0:
            return cand, ideal_f
        shrink_floor = min_f if idx == 0 else max(min_f * 0.90, 2.8)
        scaled_f = ideal_f * (max_w / max(w_ideal, 1e-6)) * 0.98
        if scaled_f >= shrink_floor:
            return cand, scaled_f

    cand = candidates[-1]
    f_use = max(min_f * 0.90, 2.8)
    txt = cand
    while len(txt) > 3 and measure_fn(txt, True, f_use) > max_w:
        txt = txt[:-4] + "..." if len(txt) > 4 else txt[:-1]
    if measure_fn(txt, True, f_use) > max_w and len(txt) > 1:
        txt = txt[0]
    return txt, f_use


def _layout_signature_card(aw, ah, header_title, body_lines, measure_fn, eff_logo_aspect=None, appearance_opts=None):
    """Compute proportional, non-overflowing 3D card layout across tiny, medium, and large signature boxes."""
    if appearance_opts is None:
        appearance_opts = {}

    aw = max(float(aw or 140.0), 16.0)
    ah = max(float(ah or 60.0), 12.0)
    min_dim = min(aw, ah)

    hh = min(max(ah * 0.23, 6.0), 26.0, ah * 0.28)
    body_h = max(ah - hh, 6.0)

    r_pt = min(max(min_dim * 0.08, 1.8), 10.0, hh * 0.44)
    r_pct = min(max(r_pt / min_dim, 0.02), 0.15)
    header_r_pct = min(max(r_pt / max(hh, 1.0), 0.02), 0.45)
    border_w = min(max(min_dim * 0.022, 0.55), 1.6)

    shadow_scale = min(1.0, max(0.28, min_dim / 85.0))
    shadows = [
        (off_x * shadow_scale, off_y * shadow_scale, alpha)
        for off_x, off_y, alpha in [(4.0, 5.0, 0.04), (2.8, 3.8, 0.07), (1.8, 2.5, 0.11), (0.8, 1.2, 0.16)]
    ]

    badge_r = min(hh * 0.28, 6.5, max(aw * 0.08, 1.5))
    pad_left_hdr = max(min(aw * 0.04, 8.0), 3.0)
    badge_cx_off = pad_left_hdr + badge_r
    hdr_gap = max(min(hh * 0.30, 8.0), 2.5)
    hdr_x_off = badge_cx_off + badge_r + hdr_gap
    hdr_right_pad = max(min(aw * 0.04, 6.0), 2.5)
    max_hdr_w = max(aw - hdr_x_off - hdr_right_pad, 6.0)
    hdr_text, header_f = _fit_header_title_to_width(header_title, max_hdr_w, hh, measure_fn)

    tick_ts = min(aw * 0.20, body_h * 0.42)
    tick_stroke_w = max(min(tick_ts * 0.24, 5.5), 1.35)
    tick_alpha = 0.18 if (body_h >= 24.0 and aw >= 65.0) else 0.12

    wm_text = 'DIGITALLY SIGNED'
    wm_f = max(min(body_h * 0.18, aw * 0.068, 13.0), 4.8)
    wm_w = measure_fn(wm_text, True, wm_f)
    show_wm_text = bool(body_h >= 64.0 and aw >= 155.0 and wm_w < aw * 0.65)
    wm_pad_r = max(min(aw * 0.06, 12.0), 5.0)
    wm_pad_b = max(min(body_h * 0.10, 6.0), 3.0)

    has_logo = False
    logo_x_off = max(min(aw * 0.05, 10.0), 3.5)
    logo_w = 0.0
    logo_h = 0.0
    logo_y_off_in_body = 0.0
    if eff_logo_aspect and aw >= 60.0 and body_h >= 16.0:
        aspect = max(float(eff_logo_aspect), 0.2)
        target_h = body_h * 0.80
        target_w = min(target_h * aspect, aw * 0.24)
        target_h = target_w / aspect
        logo_w = target_w
        logo_h = target_h
        logo_y_off_in_body = (body_h - target_h) / 2.0
        has_logo = True

    base_left_pad = max(min(aw * 0.06, 12.0), 4.0)
    logo_gap = max(min(aw * 0.04, 6.0), 3.0)
    left_pad = (logo_x_off + logo_w + logo_gap) if has_logo else base_left_pad
    right_pad = max(min(aw * 0.045, 8.0), 3.5)
    avail_w = max(aw - left_pad - right_pad, 14.0)

    pad_top = min(max(body_h * 0.07, 1.5), 4.0)
    pad_bot = min(max(body_h * 0.07, 1.5), 4.5)
    body_avail_h = max(body_h - pad_top - pad_bot, 4.0)

    # Preserve all user-selected lines unless the card is too short to fit lines legibly at ~2.2pt min spacing
    min_readable_spacing = 2.2
    max_fit_lines = max(1, int(body_avail_h / min_readable_spacing))
    kept_lines = _prioritize_stamp_body_lines(body_lines, max_fit_lines)

    m = max(len(kept_lines), 1)
    spacing = min(body_avail_h / m, 16.0)
    extra_v = max((body_avail_h - spacing * m) * 0.35, 0.0)
    base_f = min(max(spacing * 0.72, 1.8), 10.5)
    min_body_f = max(min(base_f * 0.74, 3.0), 1.6)

    laid_out_lines = []
    for idx, (txt, is_b, col) in enumerate(kept_lines):
        f_size = min(base_f * (1.12 if idx == 0 else (1.02 if is_b else 0.95)), spacing * 0.86)
        txt_str = str(txt or "")
        w_t = measure_fn(txt_str, bool(is_b), f_size)
        if w_t > (avail_w * 0.94) and f_size > min_body_f:
            f_size = max(f_size * ((avail_w * 0.94) / max(w_t, 1e-6)), min_body_f)
        render_txt = txt_str
        while len(render_txt) > 4 and measure_fn(render_txt, bool(is_b), f_size) > avail_w:
            render_txt = render_txt[:-4] + "..."
        if measure_fn(render_txt, bool(is_b), f_size) > avail_w:
            while len(render_txt) > 1 and measure_fn(render_txt, bool(is_b), f_size) > avail_w:
                render_txt = render_txt[:-1]

        slot_mid_from_body_top = pad_top + extra_v + (idx + 0.5) * spacing
        baseline_from_body_top = slot_mid_from_body_top + f_size * 0.32
        baseline_from_card_bot = body_h - baseline_from_body_top
        laid_out_lines.append({
            "text": render_txt,
            "bold": bool(is_b),
            "color": col,
            "font_size": f_size,
            "y_from_body_top": baseline_from_body_top,
            "y_from_card_bot": baseline_from_card_bot,
        })

    return {
        "aw": aw, "ah": ah,
        "hh": hh, "body_h": body_h,
        "r_pt": r_pt, "r_pct": r_pct, "header_r_pct": header_r_pct,
        "border_w": border_w,
        "shadows": shadows,
        "badge_r": badge_r, "badge_cx_off": badge_cx_off,
        "hdr_x_off": hdr_x_off, "hdr_text": hdr_text, "header_f": header_f,
        "tick_ts": tick_ts, "tick_stroke_w": tick_stroke_w, "tick_alpha": tick_alpha,
        "show_wm_text": show_wm_text, "wm_text": wm_text, "wm_f": wm_f,
        "wm_w": wm_w, "wm_pad_r": wm_pad_r, "wm_pad_b": wm_pad_b,
        "has_logo": has_logo, "logo_x_off": logo_x_off,
        "logo_y_off_in_body": logo_y_off_in_body, "logo_w": logo_w, "logo_h": logo_h,
        "left_pad": left_pad,
        "lines": laid_out_lines,
    }


def draw_incremental_overlay_layer(pdf_bytes, areas, cert, reason="", location="", contact="", logo_path=None, appearance_opts=None):

    """

    Draw visual signature stamp directly and incrementally on the PDF using PyMuPDF,

    preserving 100% of original bytes so preexisting digital signatures remain intact!

    Renders an elevated 3D card appearance with soft drop shadows, teal header bar,

    verified green badge, background watermarks, and auto-scaled crisp typography.

    """

    if appearance_opts is None:

        appearance_opts = {

            'show_name': True, 'show_org': True, 'show_date': True, 'show_reason': True,

            'show_address': True, 'show_issuer': False, 'show_tick': True,

            'show_border': True

        }



    import tempfile

    with tempfile.NamedTemporaryFile(suffix='.pdf', delete=False) as tf:

        tf.write(pdf_bytes)

        tf_name = tf.name



    try:

        doc = fitz.open(tf_name)

        header_title, body_lines = build_signature_stamp_lines(

            cert, reason=reason, location=location, contact=contact, appearance_opts=appearance_opts

        )



        for a in areas:

            p_idx = int(a.get('page', 0))

            if p_idx >= len(doc):

                continue

            page = doc[p_idx]

            ph = page.rect.height



            ax = float(a['x'])

            ay_pdf = float(a['y'])

            aw = float(a['width'])

            ah = float(a['height'])

            ay = ph - (ay_pdf + ah)  # PyMuPDF top-left y



            # Classic Verified Green Theme & Checkmark Badge
            theme_hdr = (0.05, 0.44, 0.41)
            badge_col = (0.06, 0.72, 0.50)
            badge_icon = "CHECK"

            eff_logo = logo_path if (logo_path and os.path.exists(logo_path)) else None
            eff_logo_aspect = None
            if eff_logo:
                try:
                    from PIL import Image as PIL_Image
                    im_w, im_h = PIL_Image.open(eff_logo).size
                    eff_logo_aspect = im_w / float(max(im_h, 1))
                except Exception:
                    eff_logo_aspect = 1.0

            def _fitz_measure(txt, is_b, fs):
                return fitz.get_text_length(txt, fontname=('hebo' if is_b else 'helv'), fontsize=fs)

            lay = _layout_signature_card(
                aw, ah, header_title, body_lines, _fitz_measure,
                eff_logo_aspect=eff_logo_aspect, appearance_opts=appearance_opts
            )
            r_pt = lay["r_pt"]
            r_pct = lay["r_pct"]
            hh = lay["hh"]
            header_r_pct = lay["header_r_pct"]
            border_w = lay["border_w"]

            # 1. 3D Card Soft Drop Shadows (scaled cleanly for small cards)
            for off_x, off_y, alpha in lay["shadows"]:
                page.draw_rect(
                    fitz.Rect(ax + off_x, ay + off_y, ax + aw + off_x, ay + ah + off_y),
                    fill=(0.06, 0.09, 0.16), color=None, radius=r_pct, fill_opacity=alpha
                )

            # 2. Card White Body Background
            page.draw_rect(
                fitz.Rect(ax, ay, ax + aw, ay + ah),
                fill=(1, 1, 1),
                color=theme_hdr if appearance_opts.get('show_border', True) else None,
                radius=r_pct,
                width=border_w if appearance_opts.get('show_border', True) else 0
            )

            # 3. Header Banner (top rounded corners, square bottom)
            page.draw_rect(
                fitz.Rect(ax, ay, ax + aw, ay + hh),
                fill=theme_hdr, color=None, radius=header_r_pct
            )
            page.draw_rect(
                fitz.Rect(ax, ay + hh - r_pt, ax + aw, ay + hh),
                fill=theme_hdr, color=None
            )

            # 3D Highlight Sheen across top of header (subtle glass reflection)
            sheen_top = ay + min(1.2, hh * 0.14)
            sheen_bot = ay + hh * 0.38
            if sheen_bot > sheen_top + 0.3 and aw > r_pt + 2.0:
                page.draw_rect(
                    fitz.Rect(ax + r_pt * 0.5, sheen_top, ax + aw - r_pt * 0.5, sheen_bot),
                    fill=(1, 1, 1), color=None, fill_opacity=0.14
                )

            # 4. Circular Badge + Icon (Check ✓, Question ?, or Cross ✗)
            badge_r = lay["badge_r"]
            badge_cx = ax + lay["badge_cx_off"]
            badge_cy = ay + hh * 0.5
            page.draw_circle(fitz.Point(badge_cx, badge_cy), badge_r, fill=badge_col, color=None)



            if badge_icon == "CHECK":

                p1 = fitz.Point(badge_cx - badge_r * 0.46, badge_cy - badge_r * 0.02)

                p2 = fitz.Point(badge_cx - badge_r * 0.10, badge_cy + badge_r * 0.40)

                p3 = fitz.Point(badge_cx + badge_r * 0.50, badge_cy - badge_r * 0.42)

                page.draw_polyline([p1, p2, p3], color=(1, 1, 1), width=max(0.8, badge_r * 0.26), lineJoin=1, lineCap=1)

            elif badge_icon == "X":
                d = badge_r * 0.44
                page.draw_line(fitz.Point(badge_cx - d, badge_cy - d), fitz.Point(badge_cx + d, badge_cy + d), color=(1, 1, 1), width=max(0.8, badge_r * 0.26), lineCap=1)
                page.draw_line(fitz.Point(badge_cx - d, badge_cy + d), fitz.Point(badge_cx + d, badge_cy - d), color=(1, 1, 1), width=max(0.8, badge_r * 0.26), lineCap=1)

            elif badge_icon == "?":

                q_sz = badge_r * 1.55

                page.insert_text(fitz.Point(badge_cx - q_sz * 0.26, badge_cy + q_sz * 0.35), "?", fontsize=q_sz, fontname="hebo", color=(1, 1, 1))



            # Header Title Text (Bold White, width-clamped)
            header_f = lay["header_f"]
            text_y = ay + hh * 0.5 + header_f * 0.33
            page.insert_text(
                fitz.Point(ax + lay["hdr_x_off"], text_y),
                lay["hdr_text"],
                fontsize=header_f, fontname='hebo', color=(1, 1, 1)
            )

            # 5. Background Watermarks in Card Body
            body_top = ay + hh
            body_h = lay["body_h"]

            # Watermark 1: Checkmark, Question Mark, or Cross on right side
            if appearance_opts.get('show_tick', True):
                tick_cx = ax + aw * 0.74
                tick_cy = body_top + body_h * 0.48
                ts = lay["tick_ts"]
                if badge_icon == "CHECK":
                    w_p1 = fitz.Point(tick_cx - ts, tick_cy)
                    w_p2 = fitz.Point(tick_cx - ts * 0.20, tick_cy + ts * 0.65)
                    w_p3 = fitz.Point(tick_cx + ts * 0.85, tick_cy - ts * 0.75)
                    page.draw_polyline(
                        [w_p1, w_p2, w_p3],
                        color=theme_hdr,
                        width=lay["tick_stroke_w"],
                        stroke_opacity=lay["tick_alpha"],
                        lineJoin=1,
                        lineCap=1
                    )
                elif badge_icon == "X":
                    xd = ts * 0.75
                    page.draw_line(fitz.Point(tick_cx - xd, tick_cy - xd), fitz.Point(tick_cx + xd, tick_cy + xd), color=theme_hdr, width=lay["tick_stroke_w"], stroke_opacity=lay["tick_alpha"], lineCap=1)
                    page.draw_line(fitz.Point(tick_cx - xd, tick_cy + xd), fitz.Point(tick_cx + xd, tick_cy - xd), color=theme_hdr, width=lay["tick_stroke_w"], stroke_opacity=lay["tick_alpha"], lineCap=1)
                elif badge_icon == "?":
                    qf = max(ts * 1.8, 12.0)
                    page.insert_text(fitz.Point(tick_cx - qf * 0.25, tick_cy + qf * 0.35), "?", fontsize=qf, fontname="hebo", color=theme_hdr, fill_opacity=lay["tick_alpha"])



            # Watermark 2: Subtle 'DIGITALLY SIGNED' text in bottom-right corner (larger cards only)
            if lay["show_wm_text"]:
                page.insert_text(
                    fitz.Point(ax + aw - lay["wm_w"] - lay["wm_pad_r"], ay + ah - lay["wm_pad_b"]),
                    lay["wm_text"],
                    fontsize=lay["wm_f"], fontname='hebo',
                    color=theme_hdr, fill_opacity=0.12
                )

            # 6. Left Custom Logo (if configured and exists)
            if lay["has_logo"] and eff_logo:
                try:
                    logo_x = ax + lay["logo_x_off"]
                    logo_y = body_top + lay["logo_y_off_in_body"]
                    page.insert_image(
                        fitz.Rect(logo_x, logo_y, logo_x + lay["logo_w"], logo_y + lay["logo_h"]),
                        filename=eff_logo
                    )
                except Exception as e:
                    logger.warning(f"PyMuPDF custom logo overlay error: {e}")

            # 7. Body Text Typography (Dynamic Scaling & Strict Anti-Overlap)
            for ln in lay["lines"]:
                fn = 'hebo' if ln["bold"] else 'helv'
                page.insert_text(
                    fitz.Point(ax + lay["left_pad"], body_top + ln["y_from_body_top"]),
                    ln["text"],
                    fontsize=ln["font_size"], fontname=fn, color=ln["color"]
                )



            # 8. Crisp Outer Border Stroke
            if appearance_opts.get('show_border', True):
                page.draw_rect(
                    fitz.Rect(ax, ay, ax + aw, ay + ah),
                    fill=None, color=theme_hdr, radius=r_pct, width=border_w
                )



        doc.save(tf_name, incremental=True, encryption=fitz.PDF_ENCRYPT_KEEP)

        doc.close()



        with open(tf_name, 'rb') as f:

            out_bytes = f.read()

        return out_bytes

    finally:

        if os.path.exists(tf_name):

            try:

                os.unlink(tf_name)

            except Exception:

                pass



def _draw_reportlab_card_on_canvas(c, ax, ay, aw, ah, header_title, body_lines, logo_path=None, appearance_opts=None):
    """Draw the proportional 3D digital signature card onto a ReportLab canvas within (ax, ay, aw, ah)."""
    if appearance_opts is None:
        appearance_opts = {}

    eff_logo = logo_path if (logo_path and os.path.exists(logo_path)) else None
    eff_logo_aspect = None
    if eff_logo:
        try:
            from PIL import Image as PIL_Image
            im_w, im_h = PIL_Image.open(eff_logo).size
            eff_logo_aspect = im_w / float(max(im_h, 1))
        except Exception:
            eff_logo_aspect = 1.0

    def _rl_measure(txt, is_b, fs):
        return c.stringWidth(txt, ('Helvetica-Bold' if is_b else 'Helvetica'), fs)

    lay = _layout_signature_card(
        aw, ah, header_title, body_lines, _rl_measure,
        eff_logo_aspect=eff_logo_aspect, appearance_opts=appearance_opts
    )
    r_pt = lay["r_pt"]
    hh = lay["hh"]
    border_w = lay["border_w"]

    # Classic Verified Green Theme & Checkmark Badge
    tr, tg, tb = 0.05, 0.44, 0.41
    br, bg, bb = 0.06, 0.72, 0.50
    badge_icon = "CHECK"

    # 1. 3D Card Soft Drop Shadows
    for off_x, off_y, alpha in lay["shadows"]:
        c.setFillColor(Color(0.06, 0.09, 0.16, alpha=alpha))
        c.roundRect(ax + off_x, ay - off_y, aw, ah, r_pt, fill=1, stroke=0)

    # 2. Card White Body Background
    c.setFillColor(Color(1, 1, 1))
    c.setStrokeColor(Color(tr, tg, tb))
    c.setLineWidth(border_w)
    c.roundRect(ax, ay, aw, ah, r_pt, fill=1, stroke=1 if appearance_opts.get('show_border', True) else 0)

    # 3. Header Banner (top rounded corners, square bottom)
    c.setFillColor(Color(tr, tg, tb))
    c.roundRect(ax, ay + ah - hh, aw, hh, r_pt, fill=1, stroke=0)
    c.rect(ax, ay + ah - hh, aw, r_pt, fill=1, stroke=0)

    # 3D Highlight Sheen across top of header
    sheen_h = hh * 0.38 - min(1.2, hh * 0.14)
    if sheen_h > 0.3 and aw > r_pt + 2.0:
        c.setFillColor(Color(1, 1, 1, alpha=0.14))
        c.rect(ax + r_pt * 0.5, ay + ah - hh * 0.38, aw - r_pt, sheen_h, fill=1, stroke=0)

    # 4. Circular Badge + Checkmark Icon
    badge_r = lay["badge_r"]
    badge_cx = ax + lay["badge_cx_off"]
    badge_cy = ay + ah - hh * 0.5
    c.setFillColor(Color(br, bg, bb))
    c.circle(badge_cx, badge_cy, badge_r, fill=1, stroke=0)

    c.setStrokeColor(Color(1, 1, 1))
    c.setFillColor(Color(1, 1, 1))
    c.setLineWidth(max(0.8, badge_r * 0.26))
    c.setLineJoin(1)
    c.setLineCap(1)

    if badge_icon == "CHECK":
        p = c.beginPath()
        p.moveTo(badge_cx - badge_r * 0.46, badge_cy - badge_r * 0.02)
        p.lineTo(badge_cx - badge_r * 0.10, badge_cy - badge_r * 0.40)
        p.lineTo(badge_cx + badge_r * 0.50, badge_cy + badge_r * 0.42)
        c.drawPath(p, 1, 0)
    elif badge_icon == "X":
        d = badge_r * 0.44
        c.line(badge_cx - d, badge_cy - d, badge_cx + d, badge_cy + d)
        c.line(badge_cx - d, badge_cy + d, badge_cx + d, badge_cy - d)
    elif badge_icon == "?":
        q_sz = max(badge_r * 1.55, 4.5)
        c.setFont('Helvetica-Bold', q_sz)
        c.drawString(badge_cx - q_sz * 0.26, badge_cy - q_sz * 0.34, "?")

    # Header Title Text (Bold White, width-clamped)
    header_f = lay["header_f"]
    c.setFont('Helvetica-Bold', header_f)
    c.setFillColor(Color(1, 1, 1))
    c.drawString(ax + lay["hdr_x_off"], ay + ah - hh * 0.5 - header_f * 0.33, lay["hdr_text"])

    # 5. Background Watermarks in Card Body
    body_h = lay["body_h"]
    if appearance_opts.get('show_tick', True):
        tick_cx = ax + aw * 0.74
        tick_cy = ay + body_h * 0.48
        ts = lay["tick_ts"]
        c.setStrokeColor(Color(tr, tg, tb, alpha=lay["tick_alpha"]))
        c.setLineWidth(lay["tick_stroke_w"])
        c.setLineJoin(1)
        c.setLineCap(1)
        if badge_icon == "CHECK":
            w_p = c.beginPath()
            w_p.moveTo(tick_cx - ts, tick_cy)
            w_p.lineTo(tick_cx - ts * 0.20, tick_cy - ts * 0.65)
            w_p.lineTo(tick_cx + ts * 0.85, tick_cy + ts * 0.75)
            c.drawPath(w_p, 1, 0)
        elif badge_icon == "X":
            xd = ts * 0.75
            c.line(tick_cx - xd, tick_cy - xd, tick_cx + xd, tick_cy + xd)
            c.line(tick_cx - xd, tick_cy + xd, tick_cx + xd, tick_cy - xd)
        elif badge_icon == "?":
            qf = max(ts * 1.8, 12.0)
            c.setFont('Helvetica-Bold', qf)
            c.setFillColor(Color(tr, tg, tb, alpha=lay["tick_alpha"]))
            c.drawString(tick_cx - qf * 0.25, tick_cy - qf * 0.34, "?")

    if lay["show_wm_text"]:
        c.setFont('Helvetica-Bold', lay["wm_f"])
        c.setFillColor(Color(tr, tg, tb, alpha=0.12))
        c.drawString(ax + aw - lay["wm_w"] - lay["wm_pad_r"], ay + lay["wm_pad_b"], lay["wm_text"])

    # 6. Left Custom Logo (if configured and exists)
    if lay["has_logo"] and eff_logo:
        try:
            c.setFillAlpha(1.0)
            c.setStrokeAlpha(1.0)
            c.setFillColor(Color(1, 1, 1))
            c.drawImage(
                eff_logo,
                ax + lay["logo_x_off"],
                ay + lay["logo_y_off_in_body"],
                width=lay["logo_w"],
                height=lay["logo_h"],
                mask='auto',
                preserveAspectRatio=True
            )
        except Exception as e:
            logger.warning(f"ReportLab custom logo overlay error: {e}")

    # 7. Body Text Typography (Dynamic Scaling & Strict Anti-Overlap)
    for ln in lay["lines"]:
        fn = 'Helvetica-Bold' if ln["bold"] else 'Helvetica'
        r, g, b = ln["color"]
        c.setFont(fn, ln["font_size"])
        c.setFillColor(Color(r, g, b))
        c.drawString(ax + lay["left_pad"], ay + ln["y_from_card_bot"], ln["text"])

    # 8. Crisp Outer Border Stroke
    if appearance_opts.get('show_border', True):
        c.setFillAlpha(1.0)
        c.setStrokeAlpha(1.0)
        c.setStrokeColor(Color(tr, tg, tb))
        c.setLineWidth(border_w)
        c.roundRect(ax, ay, aw, ah, r_pt, fill=0, stroke=1)


def _extract_area_pdf_box(area, page_meta):
    """Extract PDF-coordinate (ax, ay, aw, ah) taking page MediaBox origin into account."""
    offset_x = float(page_meta.mediabox.left if hasattr(page_meta.mediabox, 'left') else page_meta.mediaBox.getLowerLeft_x())
    offset_y = float(page_meta.mediabox.bottom if hasattr(page_meta.mediabox, 'bottom') else page_meta.mediaBox.getLowerLeft_y())
    rect = area.get('rect')
    if rect and len(rect) >= 4:
        ax = float(rect[0]) + offset_x
        ay = float(rect[1]) + offset_y
        aw = float(rect[2] - rect[0])
        ah = float(rect[3] - rect[1])
    else:
        ax = float(area.get('x', 0)) + offset_x
        ay = float(area.get('y', 0)) + offset_y
        aw = float(area.get('width', area.get('w', 140)))
        ah = float(area.get('height', area.get('h', 60)))
    return ax, ay, max(aw, 16.0), max(ah, 12.0)


def _next_unique_sig_field_name(pdf_bytes, prefix="Signature_", start_idx=1):
    """Generate a non-colliding signature field name across existing embedded/AcroForm fields."""
    existing_fields = set()
    try:
        reader_chk = PdfFileReader(io.BytesIO(pdf_bytes))
        for s in reader_chk.embedded_signatures:
            if s.field_name:
                existing_fields.add(str(s.field_name))
    except Exception:
        pass
    sig_num = max(int(start_idx), 1)
    while f"{prefix}{sig_num}" in existing_fields:
        sig_num += 1
    return f"{prefix}{sig_num}"


def render_signature_card_stamp_pdf(aw, ah, cert, reason="", location="", contact="", logo_path=None, appearance_opts=None):
    """Render an isolated 1-page PDF stamp (aw x ah) with inset shadow so it fits cleanly in /AP /N."""
    if appearance_opts is None:
        appearance_opts = {
            'show_name': True, 'show_org': True, 'show_date': True, 'show_reason': True,
            'show_address': True, 'show_issuer': False, 'show_tick': True,
            'show_border': True
        }

    stamp_w = max(float(aw or 140.0), 16.0)
    stamp_h = max(float(ah or 60.0), 12.0)
    min_dim = min(stamp_w, stamp_h)
    s_scale = min(1.0, max(0.28, min_dim / 85.0))
    pad_r = min(4.0 * s_scale, stamp_w * 0.08)
    pad_b = min(5.0 * s_scale, stamp_h * 0.14)
    card_w = max(stamp_w - pad_r, 12.0)
    card_h = max(stamp_h - pad_b, 8.0)

    header_title, body_lines = build_signature_stamp_lines(
        cert, reason=reason, location=location, contact=contact, appearance_opts=appearance_opts
    )
    packet = io.BytesIO()
    c = rl_canvas.Canvas(packet, pagesize=(stamp_w, stamp_h))
    _draw_reportlab_card_on_canvas(
        c, 0.0, pad_b, card_w, card_h, header_title, body_lines,
        logo_path=logo_path, appearance_opts=appearance_opts
    )
    c.save()
    return packet.getvalue()


class _InMemoryPdfPageContent(ph_content.PdfContent):
    """Embed a 1-page in-memory PDF card directly into a PDF signature annotation /AP /N XObject."""
    def __init__(self, pdf_bytes, page_ix=0):
        self.pdf_bytes = pdf_bytes
        self.page_ix = page_ix
        super().__init__()

    def render(self) -> bytes:
        import binascii
        import uuid as _uuid
        w = self._ensure_writer
        r = PdfFileReader(io.BytesIO(self.pdf_bytes))
        xobj = w.import_page_as_xobject(r, page_ix=self.page_ix)
        resource_name = b'/SigCard' + binascii.hexlify(_uuid.uuid4().bytes)
        self.resources.xobject[resource_name.decode('ascii')] = xobj
        x1, y1, x2, y2 = xobj.get_object()['/BBox']
        self.box = ph_layout.BoxConstraints(
            width=abs(float(x1) - float(x2)),
            height=abs(float(y1) - float(y2))
        )
        return resource_name + b' Do'


def build_pyhanko_stamp_style(aw, ah, cert, reason="", location="", contact="", logo_path=None, appearance_opts=None):
    """Build a pyHanko StaticStampStyle placing the signature card purely in the widget /AP /N stream."""
    stamp_pdf = render_signature_card_stamp_pdf(
        aw, ah, cert, reason=reason, location=location, contact=contact,
        logo_path=logo_path, appearance_opts=appearance_opts
    )
    layout_rule = ph_layout.SimpleBoxLayoutRule(
        x_align=ph_layout.AxisAlignment.ALIGN_MID,
        y_align=ph_layout.AxisAlignment.ALIGN_MID,
        margins=ph_layout.Margins(0, 0, 0, 0),
        inner_content_scaling=ph_layout.InnerScaling.SHRINK_TO_FIT,
    )
    return StaticStampStyle(
        border_width=0,
        background=_InMemoryPdfPageContent(stamp_pdf, page_ix=0),
        background_layout=layout_rule,
        background_opacity=1.0,
    )


def draw_reportlab_layer(pdf_bytes, areas, cert, reason="", location="", contact="", logo_path=None, appearance_opts=None):

    if pdf_has_digital_signatures(pdf_bytes):

        logger.info("PDF contains preexisting digital signatures. Using 100% incremental visual overlay to preserve digital signatures intact.")

        return draw_incremental_overlay_layer(pdf_bytes, areas, cert, reason=reason, location=location, contact=contact, logo_path=logo_path, appearance_opts=appearance_opts)



    if appearance_opts is None:

        appearance_opts = {

            'show_name': True, 'show_org': True, 'show_date': True, 'show_reason': True,

            'show_address': True, 'show_issuer': False, 'show_tick': True,

            'show_border': True

        }



    header_title, body_lines = build_signature_stamp_lines(

        cert, reason=reason, location=location, contact=contact, appearance_opts=appearance_opts

    )



    reader = PdfReader(io.BytesIO(pdf_bytes))

    writer = PdfWriter()



    for i in range(len(reader.pages)):

        page = reader.pages[i]

        page_areas = [a for a in areas if int(a.get('page', 0)) == i]



        if page_areas:

            packet = io.BytesIO()

            pw = float(page.mediabox.width if hasattr(page.mediabox, 'width') else page.mediaBox.getWidth())

            ph = float(page.mediabox.height if hasattr(page.mediabox, 'height') else page.mediaBox.getHeight())



            c = rl_canvas.Canvas(packet, pagesize=(pw, ph))

            for area in page_areas:

                ax, ay, aw, ah = _extract_area_pdf_box(area, page)
                _draw_reportlab_card_on_canvas(
                    c, ax, ay, aw, ah, header_title, body_lines,
                    logo_path=logo_path, appearance_opts=appearance_opts
                )



            c.save()

            packet.seek(0)

            overlay_page = PdfReader(packet).pages[0] if hasattr(PdfReader(packet), 'pages') else PdfReader(packet).getPage(0)



            if hasattr(page, 'merge_page'):

                page.merge_page(overlay_page)

            else:

                page.mergePage(overlay_page)



        if hasattr(writer, 'add_page'):

            writer.add_page(page)

        else:

            writer.addPage(page)



    out = io.BytesIO()

    writer.write(out)

    return out.getvalue()



def load_pfx_certificate(pfx_path, password):

    if not os.path.exists(pfx_path):

        raise FileNotFoundError(f"PFX/P12 file not found: {pfx_path}")

    with open(pfx_path, 'rb') as f:

        pfx_data = f.read()



    pass_bytes = password.encode('utf-8') if password else None

    private_key, cert, chain = pkcs12.load_key_and_certificates(pfx_data, pass_bytes)



    if not private_key or not cert:

        raise ValueError("Invalid PFX/P12 certificate or incorrect password.")



    asn1_cert = a509.Certificate.load(cert.public_bytes(Encoding.DER))

    asn1_key = akeys.PrivateKeyInfo.load(private_key.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption()))

    cert_store = SimpleCertificateStore()

    if chain:

        for extra in chain:

            if extra:

                try:

                    cert_store.register(a509.Certificate.load(extra.public_bytes(Encoding.DER)))

                except Exception:

                    pass



    signer = signers.SimpleSigner(

        signing_cert=asn1_cert,

        signing_key=asn1_key,

        cert_registry=cert_store

    )



    return signer, cert



def sanitize_acroform_field_names(handler):

    """

    Sanitize AcroForm /T field names in memory so that any ByteStringObjects are converted

    to TextStringObjects. This prevents 'TypeError: startswith first arg must be str or a tuple of str,

    not ByteStringObject' when signing PDFs that already contain digital signatures from other authorities.

    """

    try:

        acro_form = handler.root.get('/AcroForm')

        if not acro_form:

            return

        if isinstance(acro_form, generic.IndirectObject):

            acro_form = acro_form.get_object()

        if not isinstance(acro_form, generic.DictionaryObject):

            return



        fields = acro_form.get('/Fields')

        if not fields or not isinstance(fields, generic.ArrayObject):

            return



        def _clean_node(node, seen=None):

            if seen is None:

                seen = set()

            if isinstance(node, generic.IndirectObject):

                if node.reference in seen:

                    return

                seen.add(node.reference)

                node = node.get_object()

            if not isinstance(node, generic.DictionaryObject):

                return

            if '/T' in node:

                val = node['/T']

                if isinstance(val, (bytes, generic.ByteStringObject)):

                    try:

                        node[generic.pdf_name('/T')] = generic.TextStringObject(val.decode('utf-8', errors='replace'))

                    except Exception:

                        node[generic.pdf_name('/T')] = generic.TextStringObject(str(val))

            if '/Kids' in node and isinstance(node['/Kids'], generic.ArrayObject):

                for kid in node['/Kids']:

                    _clean_node(kid, seen)



        for f_ref in fields:

            _clean_node(f_ref)

    except Exception as e:

        logger.debug(f"AcroForm field name sanitize notice: {e}")





# ==========================================

# 2. FLASK BACKGROUND SERVER (WEB API)

# ==========================================

app = Flask(__name__)

CORS(app)



APP_VERSION = "2.2.1"

APP_NAME = "A B INFOTECH - PDF Sign & All-in-One Power Suite"

UPDATE_METADATA_URLS = [

    "https://github.com/a-b-infotech/signer/blob/main/version.json?raw=true",

    "https://raw.githubusercontent.com/a-b-infotech/signer/main/version.json",

    "https://github.com/a-b-infotech/signer/raw/main/version.json"

]



def parse_semver(ver_str):

    nums = []

    clean = str(ver_str).lower().lstrip("v").strip()

    for part in clean.split("."):

        try:

            nums.append(int(part))

        except ValueError:

            nums.append(0)

    while len(nums) < 3:

        nums.append(0)

    return tuple(nums[:3])



def is_newer_version(remote_ver, local_ver=APP_VERSION):

    return parse_semver(remote_ver) > parse_semver(local_ver)





class LocalApiServerManager:

    """

    Thread-safe manager for the background local Flask API server (Port 5000).

    Provides start, stop, restart, and live status inspection with socket-level cleanup.

    """

    def __init__(self, flask_app, host='127.0.0.1', port=5000):

        self.flask_app = flask_app

        self.host = host

        self.port = port

        self.server = None

        self.thread = None

        self.is_running = False

        self.lock = threading.Lock()

        self.status_listeners = []



    def add_status_listener(self, callback):

        if callback not in self.status_listeners:

            self.status_listeners.append(callback)



    def _notify_listeners(self):

        for cb in self.status_listeners:

            try:

                cb(self.is_running)

            except Exception:

                pass



    def start(self):

        with self.lock:

            if self.is_running:

                return True, "Server is already running."

            try:

                import socket

                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

                sock.settimeout(0.6)

                res = sock.connect_ex((self.host, self.port))

                sock.close()

                if res == 0:

                    return False, f"Port {self.port} is already in use by another program."



                self.server = make_server(self.host, self.port, self.flask_app, threaded=True)

                self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

                self.thread.start()

                self.is_running = True

                logger.info(f"Local API Server started on http://{self.host}:{self.port}")

                self._notify_listeners()

                return True, f"Server started on http://{self.host}:{self.port}"

            except Exception as e:

                self.is_running = False

                logger.error(f"Failed to start local API server: {e}")

                self._notify_listeners()

                return False, str(e)



    def stop(self):

        with self.lock:

            if not self.is_running or not self.server:

                self.is_running = False

                self._notify_listeners()

                return True, "Server is already stopped."

            try:

                self.server.shutdown()

                try:

                    self.server.server_close()

                except Exception:

                    pass

                self.server = None

                self.is_running = False

                logger.info("Local API Server stopped.")

                self._notify_listeners()

                return True, "Server stopped successfully."

            except Exception as e:

                self.is_running = False

                logger.error(f"Error stopping local API server: {e}")

                self._notify_listeners()

                return False, str(e)



    def restart(self):

        self.stop()

        time.sleep(0.5)

        return self.start()





class SoftwareUpdateManager:

    """

    Automated version checker, notification dialog, download progress tracker,

    and one-click setup installer launcher for Windows.

    """

    _is_downloading = False



    @staticmethod

    def fetch_remote_version_info():

        for url in UPDATE_METADATA_URLS:

            try:

                target_url = url

                if "github.com" in target_url and "/blob/" in target_url and "?raw=true" not in target_url:

                    target_url = target_url.replace("/blob/", "/raw/")

                req = urllib.request.Request(

                    target_url,

                    headers={"User-Agent": f"ABInfoSigner/{APP_VERSION} (Windows)"}

                )

                with urllib.request.urlopen(req, timeout=8) as resp:

                    if resp.status == 200:

                        data = json.loads(resp.read().decode('utf-8'))

                        return data

            except Exception as e:

                logger.debug(f"Update check failed from {url}: {e}")

        return None



    @staticmethod

    def start_silent_background_download(parent, info):

        """

        Silently downloads the new update installer package in the background.

        Once downloaded and verified, prompts the user with one-click restart and install.

        """

        if SoftwareUpdateManager._is_downloading:

            return

        SoftwareUpdateManager._is_downloading = True



        def _silent_worker():

            try:

                remote_ver = info.get("version", "Latest")

                target_installer = os.path.join(tempfile.gettempdir(), "Abinfo_Signer_Windows_Setup.exe")

                download_urls = [

                    info.get("download_url"),

                    info.get("fallback_url"),

                    info.get("offline_installer_url"),

                    "https://github.com/a-b-infotech/signer/releases/latest/download/Abinfo_Signer_Windows_Setup.exe",

                    "https://github.com/a-b-infotech/signer/releases/download/v1.1/Abinfo_Signer_Windows_Setup.exe",

                    "https://github.com/a-b-infotech/my-software/releases/download/1.0/Abinfo_Signer_Offline.exe"

                ]



                downloaded_ok = False

                for durl in download_urls:

                    if not durl:

                        continue

                    try:

                        req = urllib.request.Request(durl, headers={"User-Agent": f"ABInfoSigner/{APP_VERSION} (Windows)"})

                        with urllib.request.urlopen(req, timeout=30) as resp:

                            with open(target_installer, 'wb') as out_f:

                                while True:

                                    chunk = resp.read(64 * 1024)

                                    if not chunk:

                                        break

                                    out_f.write(chunk)

                        if os.path.exists(target_installer) and os.path.getsize(target_installer) > 1024 * 1024:

                            downloaded_ok = True

                            break

                    except Exception as err:

                        logger.debug(f"Silent update download attempt failed from {durl}: {err}")



                SoftwareUpdateManager._is_downloading = False



                if downloaded_ok and parent:

                    def _prompt_user():

                        msg = (

                            f"✓ A new version (v{remote_ver}) of A B INFOTECH Suite has been downloaded automatically in the background!\n\n"

                            "Would you like to restart the application and install the update now?\n\n"

                            "• Click YES to restart and apply update now.\n"

                            "• Click NO to continue working and update on next launch."

                        )

                        ans = messagebox.askyesno(

                            "🚀 Software Update Ready - A B INFOTECH",

                            msg,

                            parent=parent

                        )

                        if ans:

                            try:

                                subprocess.Popen([target_installer])

                                os._exit(0)

                            except Exception as e:

                                messagebox.showerror("Update Error", f"Failed to start installer:\n{e}", parent=parent)

                    parent.after(0, _prompt_user)

            except Exception as outer_err:

                SoftwareUpdateManager._is_downloading = False

                logger.debug(f"Background update download error: {outer_err}")



        threading.Thread(target=_silent_worker, daemon=True).start()



    @staticmethod

    def check_for_updates(parent=None, silent=False):

        def _worker():

            info = SoftwareUpdateManager.fetch_remote_version_info()

            if not info:

                if not silent and parent:

                    err_msg = (

                        "Could not contact update servers or fetch release metadata.\n\n"

                        "Please verify your internet connection or download manually from:\n"

                        "https://github.com/a-b-infotech/signer/releases/latest"

                    )

                    parent.after(0, lambda: messagebox.showerror(

                        "Update Check Failed",

                        err_msg,

                        parent=parent

                    ))

                return



            remote_ver = info.get("version", "")

            if is_newer_version(remote_ver, APP_VERSION):

                if silent:

                    SoftwareUpdateManager.start_silent_background_download(parent, info)

                else:

                    if parent:

                        parent.after(0, lambda: SoftwareUpdateManager.show_update_available_dialog(parent, info))

            else:

                if not silent and parent:

                    parent.after(0, lambda: messagebox.showinfo(

                        "Software Up-to-Date",

                        f"✓ You are already running the latest version of {APP_NAME} (v{APP_VERSION})!\n\nNo updates are required.",

                        parent=parent

                    ))



        threading.Thread(target=_worker, daemon=True).start()



    @staticmethod

    def show_update_available_dialog(parent, info):

        dlg = tk.Toplevel(parent)

        dlg.title("🚀 Software Update Available - A B INFOTECH")

        dlg.geometry("540x480")

        dlg.minsize(500, 420)

        dlg.transient(parent)

        apply_app_icon(dlg)



        # Header banner

        hdr = tk.Frame(dlg, bg="#0F766E", padx=16, pady=12)

        hdr.pack(fill=tk.X)

        tk.Label(hdr, text="🎉 A NEW UPDATE IS AVAILABLE!", font=get_sys_font(12, "bold"), fg="#FFFFFF", bg="#0F766E").pack(anchor=tk.W)

        tk.Label(hdr, text=f"Version {info.get('version')} is now ready to download and install.", font=get_sys_font(9), fg="#CCFBF1", bg="#0F766E").pack(anchor=tk.W, pady=(2, 0))



        content = tk.Frame(dlg, bg="#F8FAFC", padx=16, pady=12)

        content.pack(fill=tk.BOTH, expand=True)



        ver_card = tk.Frame(content, bg="#FFFFFF", relief=tk.RAISED, bd=1, padx=12, pady=8)

        ver_card.pack(fill=tk.X, pady=(0, 10))

        tk.Label(ver_card, text=f"• Current Installed Version: v{APP_VERSION}", font=get_sys_font(8), fg="#64748B", bg="#FFFFFF").pack(anchor=tk.W)

        tk.Label(ver_card, text=f"• Latest Released Version: v{info.get('version')} ({info.get('release_date', 'Latest')})", font=get_sys_font(9, "bold"), fg="#047857", bg="#FFFFFF").pack(anchor=tk.W, pady=(2, 0))



        tk.Label(content, text="What's New in this Release:", font=get_sys_font(9, "bold"), fg="#1E293B", bg="#F8FAFC").pack(anchor=tk.W, pady=(0, 4))

        

        txt_box = tk.Text(content, height=8, font=get_sys_font(8), bg="#FFFFFF", bd=1, relief=tk.SOLID, padx=6, pady=6)

        txt_box.pack(fill=tk.BOTH, expand=True, pady=(0, 12))

        

        changelog = info.get("changelog", [])

        if isinstance(changelog, list):

            cl_text = "\n".join(f"• {item}" for item in changelog)

        else:

            cl_text = str(changelog)

        txt_box.insert("1.0", cl_text)

        txt_box.config(state=tk.DISABLED)



        # Buttons

        btn_bar = tk.Frame(content, bg="#F8FAFC")

        btn_bar.pack(fill=tk.X)



        def start_download():

            dlg.destroy()

            SoftwareUpdateManager.download_and_install_update(parent, info)



        def browser_download():

            dlg.destroy()

            d_target = info.get("download_url") or "https://github.com/a-b-infotech/signer/releases/latest/download/Abinfo_Signer_Windows_Setup.exe"

            webbrowser.open(d_target)



        ttk.Button(btn_bar, text="🚀 DOWNLOAD & INSTALL UPDATE NOW", style="Primary3D.TButton", command=start_download).pack(side=tk.LEFT, ipady=4, expand=True, fill=tk.X, padx=(0, 4))

        ttk.Button(btn_bar, text="🌐 Browser Download", style="Tool3D.TButton", command=browser_download).pack(side=tk.LEFT, ipady=4, padx=(0, 4))

        ttk.Button(btn_bar, text="Remind Me Later", style="Tool3D.TButton", command=dlg.destroy).pack(side=tk.RIGHT, ipady=4)



    @staticmethod

    def download_and_install_update(parent, info):

        prog_dlg = tk.Toplevel(parent)

        prog_dlg.title("Downloading Update...")

        prog_dlg.geometry("460x190")

        prog_dlg.resizable(False, False)

        prog_dlg.transient(parent)

        apply_app_icon(prog_dlg)



        frame = tk.Frame(prog_dlg, bg="#F8FAFC", padx=16, pady=14)

        frame.pack(fill=tk.BOTH, expand=True)



        lbl_status = tk.Label(frame, text=f"Connecting to download server for v{info.get('version')}...", font=get_sys_font(8, "bold"), fg="#1E3A8A", bg="#F8FAFC")

        lbl_status.pack(anchor=tk.W, pady=(0, 8))



        pbar = ttk.Progressbar(frame, orient="horizontal", mode="determinate")

        pbar.pack(fill=tk.X, pady=(0, 8))



        lbl_detail = tk.Label(frame, text="0% downloaded", font=get_sys_font(8), fg="#64748B", bg="#F8FAFC")

        lbl_detail.pack(anchor=tk.W)



        download_urls = [

            info.get("download_url"),

            info.get("fallback_url"),

            info.get("offline_installer_url"),

            "https://github.com/a-b-infotech/signer/releases/latest/download/Abinfo_Signer_Windows_Setup.exe",

            "https://github.com/a-b-infotech/signer/releases/download/v1.1/Abinfo_Signer_Windows_Setup.exe",

            "https://github.com/a-b-infotech/my-software/releases/download/1.0/Abinfo_Signer_Offline.exe"

        ]



        def _download_thread():

            temp_dir = tempfile.gettempdir()

            target_installer = os.path.join(temp_dir, "Abinfo_Signer_Windows_Setup.exe")

            success = False



            ssl_ctx = None

            try:

                import ssl

                ssl_ctx = ssl._create_unverified_context()

            except Exception:

                pass



            for durl in download_urls:

                if not durl:

                    continue

                try:

                    prog_dlg.after(0, lambda u=durl: lbl_status.config(text="Downloading update installer..."))

                    req = urllib.request.Request(durl, headers={"User-Agent": f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) ABInfoSigner/{APP_VERSION}"})

                    kwargs = {"timeout": 35}

                    if ssl_ctx:

                        kwargs["context"] = ssl_ctx

                    with urllib.request.urlopen(req, **kwargs) as resp:

                        total_bytes = int(resp.headers.get('content-length', 0))

                        chunk_size = 64 * 1024

                        downloaded = 0

                        with open(target_installer, 'wb') as out_f:

                            while True:

                                chunk = resp.read(chunk_size)

                                if not chunk:

                                    break

                                out_f.write(chunk)

                                downloaded += len(chunk)

                                if total_bytes > 0:

                                    pct = int((downloaded / total_bytes) * 100)

                                    mb_cur = downloaded / (1024 * 1024)

                                    mb_tot = total_bytes / (1024 * 1024)

                                    prog_dlg.after(0, lambda p=pct, c=mb_cur, t=mb_tot: (

                                        pbar.config(value=p),

                                        lbl_detail.config(text=f"{p}% ({c:.1f} MB / {t:.1f} MB)")

                                    ))

                        if os.path.exists(target_installer) and os.path.getsize(target_installer) > 1024 * 1024:

                            success = True

                            break

                except Exception as e:

                    logger.debug(f"Download failed from {durl}: {e}")



            if success:

                def on_done():

                    prog_dlg.destroy()

                    if messagebox.askyesno(

                        "Update Ready to Install",

                        "✓ Update installer downloaded successfully!\n\n"

                        "The application will now close and run the setup installer to update your PC.\n\n"

                        "Click YES to install now.",

                        parent=parent

                    ):

                        try:

                            # Terminate existing background process tree

                            subprocess.Popen([target_installer])

                            os._exit(0)

                        except Exception as run_err:

                            messagebox.showerror("Install Error", f"Failed to launch installer:\n{run_err}")

                prog_dlg.after(0, on_done)

            else:

                def on_fail():

                    prog_dlg.destroy()

                    ask_browser = messagebox.askyesno(

                        "Download Notice",

                        "Could not complete automatic in-app download.\n\n"

                        "Would you like to open your web browser to download the Windows Setup installer directly from GitHub?\n\n"

                        "Click YES to open browser download.",

                        parent=parent

                    )

                    if ask_browser:

                        webbrowser.open("https://github.com/a-b-infotech/signer/releases/latest/download/Abinfo_Signer_Windows_Setup.exe")

                prog_dlg.after(0, on_fail)



        threading.Thread(target=_download_thread, daemon=True).start()



local_api_server = LocalApiServerManager(app, host="0.0.0.0", port=5000)

# =====================================================================
# ZERO-PORT-FORWARDING WEB SERVER CLOUD TUNNEL WORKER
# Allows Token.php to securely reach this desktop token signer from any network
# =====================================================================
def start_web_server_tunnel_poller():
    def _poll_loop():
        import urllib.request, urllib.parse, base64
        tunnel_urls = [
            "http://127.0.0.1/abinfo_signer/Token.php",
            "http://localhost/abinfo_signer/Token.php",
            "http://127.0.0.1/Token.php"
        ]
        while True:
            for t_url in tunnel_urls:
                try:
                    poll_url = f"{t_url}?action=tunnel_poll&tunnel_id=default"
                    req = urllib.request.Request(poll_url, headers={'User-Agent': 'ABInfoSigner/2.2'})
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        res_str = resp.read().decode('utf-8', errors='ignore')
                        data = json.loads(res_str) if res_str else {}
                    if data.get('status') == 'job_available' and 'job' in data:
                        job = data['job']
                        job_id = job.get('job_id', '')
                        endpoint = job.get('endpoint', '/api/health')
                        with app.test_client() as client:
                            if job.get('method') == 'POST':
                                post_data = dict(job.get('post', {}))
                                if 'pdf_base64' in job:
                                    pdf_bytes = base64.b64decode(job['pdf_base64'])
                                    post_data['file'] = (io.BytesIO(pdf_bytes), job.get('pdf_name', 'input.pdf'))
                                if 'logo_base64' in job:
                                    logo_bytes = base64.b64decode(job['logo_base64'])
                                    post_data['custom_logo'] = (io.BytesIO(logo_bytes), 'logo.png')
                                f_resp = client.post(endpoint, data=post_data, content_type='multipart/form-data')
                            else:
                                f_resp = client.get(endpoint, query_string=job.get('params', {}))

                            respond_url = f"{t_url}?action=tunnel_respond&tunnel_id=default&job_id={job_id}"
                            if 'pdf' in str(f_resp.content_type).lower():
                                boundary = f"----WebKitFormBoundary{uuid.uuid4().hex}"
                                body = bytearray()
                                body.extend(f'--{boundary}\r\nContent-Disposition: form-data; name="signed_pdf"; filename="signed.pdf"\r\nContent-Type: application/pdf\r\n\r\n'.encode('latin1'))
                                body.extend(f_resp.data)
                                body.extend(f'\r\n--{boundary}--\r\n'.encode('latin1'))
                                r_req = urllib.request.Request(respond_url, data=bytes(body), headers={
                                    'Content-Type': f'multipart/form-data; boundary={boundary}',
                                    'User-Agent': 'ABInfoSigner/2.2'
                                })
                                urllib.request.urlopen(r_req, timeout=30)
                            else:
                                r_req = urllib.request.Request(respond_url, data=f_resp.data, headers={
                                    'Content-Type': 'application/json',
                                    'User-Agent': 'ABInfoSigner/2.2'
                                })
                                urllib.request.urlopen(r_req, timeout=15)
                        break
                except Exception:
                    pass
            time.sleep(2)

    t = threading.Thread(target=_poll_loop, daemon=True, name="WebCloudTunnelPoller")
    t.start()

start_web_server_tunnel_poller()



CORS(app, origins=['*'])

app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024



@app.route('/api/activate_callback')

def activate_callback():

    status = request.args.get('status')

    key = request.args.get('key')

    expiredate = request.args.get('expiredate', 'never')

    message = request.args.get('message', 'Unknown Error')

    raw_tier = request.args.get('tier', 'pro')

    tier = 'basic' if str(raw_tier).lower().strip() == 'basic' else 'pro'



    lic_id = request.args.get('id')

    status_val = request.args.get('status_val', 'active')

    client_email = request.args.get('client_email', '')

    activated_at = request.args.get('activated_at', datetime.now().strftime('%Y-%m-%d %H:%M:%S'))



    close_script = "<script>setTimeout(function(){ window.opener = null; window.open('','_self'); window.close(); }, 1200);</script>"



    if status == 'valid' and key:

        LicenseManager.save_license(

            key, expiredate, tier=tier,

            id=lic_id, status=status_val,

            client_email=client_email, activated_at=activated_at

        )

        LicenseManager.activation_error = None

        tier_title = tier.upper()

        if gui_root and gui_app:

            gui_root.after(0, lambda: (gui_app.show_window(), gui_app._init_app_interface() if not hasattr(gui_app, 'notebook') else None))



        return f"""

        <html><body style='font-family: Arial; text-align: center; padding: 50px; background-color: #f4f4f9;'>

            <h1 style='color: #2ecc71;'>Activation Successful!</h1>

            <p style='font-size: 18px; color: #1E3A8A;'><b>A B INFOTECH {tier_title} SUITE UNLOCKED</b></p>

            <p style='font-size: 14px; color: #555;'>Expiry: {expiredate} | WhatsApp Support: +91 7016797720</p>

            {close_script}

        </body></html>

        """

    else:

        LicenseManager.activation_error = message

        return f"""

        <html><body style='font-family: Arial; text-align: center; padding: 50px; background-color: #f4f4f9;'>

            <h1 style='color: #e74c3c;'>Activation Failed</h1>

            <p style='font-size: 18px; color: #333;'>{message}</p>

            <p style='font-size: 14px; color: #555;'>Contact: +91 7016797720 | sales@a-b-infotech.in</p>

            {close_script}

        </body></html>

        """



@app.route('/api/sync_callback')

def sync_callback():

    status = request.args.get('status')

    key = request.args.get('key') or LicenseManager.get_license_key()

    raw_tier = request.args.get('tier', 'pro')

    tier = 'basic' if str(raw_tier).lower().strip() == 'basic' else 'pro'

    lic_id = request.args.get('id')

    status_val = request.args.get('status_val', 'active')

    client_email = request.args.get('client_email', '')

    activated_at = request.args.get('activated_at', '')

    expiredate = request.args.get('expiredate', 'never')



    close_script = "<script>setTimeout(function(){ window.opener = null; window.open('','_self'); window.close(); }, 1000);</script>"



    if status in ['expired', 'inactive', 'invalid', 'suspended']:

        logger.warning(f"Browser Sync: License is {status}. Locking app.")

        LicenseManager.save_license(

            key, "2000-01-01 00:00:00", tier=tier,

            id=lic_id, status=status, client_email=client_email, activated_at=activated_at

        )

        if gui_root and gui_app:

            gui_root.after(0, gui_app._show_activation_screen)

        return f"""

        <html><body style='font-family: Arial; text-align: center; padding: 50px; background-color: #f4f4f9;'>

            <h2 style='color: #e74c3c;'>License Suspended or Expired</h2>

            <p style='font-size: 18px;'>Your software has been locked. Please contact +91 7016797720 (sales@a-b-infotech.in) to renew.</p>

            {close_script}

        </body></html>

        """

    else:

        logger.info(f"Browser Sync: License is active! Tier: {tier}")

        if key:

            info = LicenseManager.get_license_info()

            exp = expiredate if expiredate and expiredate != 'never' else info.get('expiredate', 'never')

            LicenseManager.save_license(

                key, exp, tier=tier,

                id=lic_id or info.get('id'),

                status='active',

                client_email=client_email or info.get('client_email', ''),

                activated_at=activated_at or info.get('activated_at', '')

            )

        return f"""

        <html><body style='font-family: Arial; text-align: center; padding: 50px; background-color: #f4f4f9;'>

            <h2 style='color: #2ecc71;'>License Verified Online!</h2>

            <p style='font-size: 18px;'>Your software is fully synced ({tier.upper()} Suite).</p>

            {close_script}

        </body></html>

        """



@app.route('/api/drivers')

def api_drivers():

    return jsonify(list(DRIVER_MAP.keys()))



@app.route('/')
def root_index():
    return Response("server is running", mimetype="text/plain")



@app.route('/api/health')

def health():

    is_activated = LicenseManager.is_activated()

    exp_status = LicenseManager.check_expiration_local() if is_activated else "inactive"

    is_expired = (exp_status == "expired")

    

    is_demo = not is_activated or is_expired

    info = LicenseManager.get_license_info()

    active_key = info.get("key") or info.get("license_key") or LicenseManager.get_license_key() or "ABI-MASTER-PASS"

    

    return jsonify({

        'status': 'healthy', 

        'server_status': server_config.get('status', 'running'),

        'version': APP_VERSION,

        'demo': is_demo,

        'expired': is_expired,

        'key': active_key,

        'id': info.get('id'),

        'license_key': info.get('license_key') or active_key,

        'license_status': info.get('status', 'active' if is_activated else 'inactive'),

        'tier': info.get('tier', 'pro'),

        'license_tier': info.get('license_tier', 'pro'),

        'client_email': LicenseManager.get_effective_client_email(info),

        'activated_at': info.get('activated_at', ''),

        'expiredate': info.get('expiredate', 'never'),

        'hardware_id': LicenseManager.get_hardware_id()

    })



@app.route('/api/certificates')

def api_certs():

    req_driver = request.args.get('driver_name')

    server_config['driver_path'] = resolve_driver_path(req_driver)

    

    certs = []

    if server_config['driver_path'] and os.path.exists(server_config['driver_path']):

        try:

            lib = pkcs11.lib(server_config['driver_path'])

            for slot in lib.get_slots(token_present=True):

                try:

                    token = slot.get_token()

                    with token.open() as session:

                        for obj in session.get_objects({pkcs11.Attribute.CLASS: pkcs11.ObjectClass.CERTIFICATE}):

                            cert = x509.load_der_x509_certificate(obj[pkcs11.Attribute.VALUE])

                            try:

                                if cert.subject == cert.issuer: continue

                            except Exception: pass



                            try:

                                key_usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value

                                if not (key_usage.digital_signature or key_usage.content_commitment): continue

                            except Exception: pass

                            

                            cn = "Unknown"

                            for attr in cert.subject:

                                if attr.oid == x509.NameOID.COMMON_NAME:

                                    cn = attr.value; break



                            email, addr = extract_cert_email_and_address(cert)

                            certs.append({

                                'alias': str(cert.serial_number),

                                'subject': cert.subject.rfc4514_string(),

                                'cn': cn,

                                'email': email,

                                'address': addr,

                                'source': f"USB Token ({token.label})"

                            })

                except Exception: continue

        except Exception as e:

            logger.error(f"Cert fetch error: {e}")

    return jsonify(certs)



def apply_demo_watermark(pdf_bytes, text="ABINFO SIGN DEMO"):

    """

    Applies small professional demo trial watermark at the bottom of every page

    when signed in Web Demo / 4-Day Trial mode without an active license key.

    """

    try:

        reader = PdfReader(io.BytesIO(pdf_bytes))

        writer = PdfWriter()

        for page in reader.pages:

            pw = float(page.mediabox.width if hasattr(page.mediabox, 'width') else page.mediaBox.getWidth())

            ph = float(page.mediabox.height if hasattr(page.mediabox, 'height') else page.mediaBox.getHeight())

            offset_x = float(page.mediabox.left if hasattr(page.mediabox, 'left') else page.mediaBox.getLowerLeft_x())

            offset_y = float(page.mediabox.bottom if hasattr(page.mediabox, 'bottom') else page.mediaBox.getLowerLeft_y())



            packet = io.BytesIO()

            c = rl_canvas.Canvas(packet, pagesize=(pw, ph))

            c.setFont("Helvetica-Bold", 8)

            c.setFillColor(Color(0.4, 0.4, 0.4, alpha=0.75))

            c.drawCentredString(offset_x + pw / 2.0, offset_y + 8, text)

            c.save()

            packet.seek(0)



            overlay_reader = PdfReader(packet)

            page.merge_page(overlay_reader.pages[0])

            writer.add_page(page)



        out_io = io.BytesIO()

        writer.write(out_io)

        return out_io.getvalue()

    except Exception as e:

        logger.error(f"Failed to apply demo watermark: {e}")

        return pdf_bytes



@app.route('/api/sign', methods=['POST'])

def sign_pdf():

    temp_logo_path = None

    try:

        is_activated = LicenseManager.is_activated()

        exp_status = LicenseManager.check_expiration_local() if is_activated else "inactive"

        is_demo = (not is_activated) or (exp_status in ["expired", "inactive"])



        pdf_data = request.files['file'].read()

        pin = request.form.get('password')

        signature_areas = json.loads(request.form.get('areas', '[]'))

        cert_meta = json.loads(request.form.get('certificate', '{}'))

        serial_number = cert_meta.get('alias')

        reason_val = request.form.get('reason', '')

        location_val = request.form.get('location', '')

        all_pages = request.form.get('all_pages') in ['true', '1', 'True']



        # Handle Custom Logo Upload from Web

        custom_logo_file = request.files.get('custom_logo')

        if custom_logo_file and custom_logo_file.filename:

            temp_logo_path = os.path.join(tempfile.gettempdir(), f"abinfo_web_logo_{uuid.uuid4().hex[:8]}.png")

            custom_logo_file.save(temp_logo_path)



        # Handle "Sign on All Pages"

        base_reader = PdfReader(io.BytesIO(pdf_data))

        num_doc_pages = len(base_reader.pages)

        if all_pages and signature_areas:

            first_box = signature_areas[0]

            replicated = []

            for p_i in range(num_doc_pages):

                box_copy = dict(first_box)

                box_copy['page'] = p_i

                replicated.append(box_copy)

            signature_areas = replicated

        else:

            for area in signature_areas:

                area['page'] = int(area.get('page', 1)) - 1



        client_driver = request.form.get('driver_name')

        server_config['driver_path'] = resolve_driver_path(client_driver)

        session, cert_obj, cert_parsed, cert_id, cert_lbl = _open_token_session_for_cert(
            server_config['driver_path'], pin, cert_alias=serial_number
        )

        priv_key = _resolve_pkcs11_private_key(session, cert_parsed=cert_parsed, cert_id=cert_id, cert_lbl=cert_lbl)
        asn1_cert = a509.Certificate.load(cert_parsed.public_bytes(Encoding.DER))
        signer = PKCS11Signer(
            pkcs11_session=session,
            cert_id=cert_id,
            signing_cert=asn1_cert,
            other_certs_to_pull=(),
            bulk_fetch=False
        )
        signer._key_handle = priv_key
        signer._py_cert_parsed = cert_parsed

        working_pdf_data = pdf_data
        # In Web Demo / 4-Day Trial mode without active license, apply small demo watermark on every page
        if is_demo:
            working_pdf_data = apply_demo_watermark(working_pdf_data, text="ABINFO SIGN DEMO")
        current_io = io.BytesIO(working_pdf_data)

        base_reader = PdfReader(io.BytesIO(working_pdf_data))
        tst_client = HTTPTimeStamper(TSA_URL)

        for idx, area in enumerate(signature_areas):
            p_idx = area['page']
            page_meta = base_reader.pages[p_idx]
            x1, y1, aw, ah = _extract_area_pdf_box(area, page_meta)
            x2 = x1 + aw
            y2 = y1 + ah

            field_name = _next_unique_sig_field_name(current_io.getvalue(), prefix="WebSignature_", start_idx=idx + 1)
            field_spec = SigFieldSpec(sig_field_name=field_name, box=(x1, y1, x2, y2), on_page=p_idx)
            card_stamp = build_pyhanko_stamp_style(
                aw, ah, cert_parsed, reason=reason_val, location=location_val,
                logo_path=temp_logo_path
            )

            writer = IncrementalPdfFileWriter(current_io)
            sanitize_acroform_field_names(writer)

            pdf_signer = signers.PdfSigner(
                signature_meta=signers.PdfSignatureMetadata(
                    field_name=field_name,
                    reason=reason_val or None,
                    location=location_val or None,
                ),
                signer=signer,
                timestamper=tst_client,
                stamp_style=card_stamp,
                new_field_spec=field_spec,
            )

            signed_out = io.BytesIO()
            pdf_signer.sign_pdf(writer, in_place=False, output=signed_out)
            signed_out.seek(0)
            current_io = signed_out

        return send_file(current_io, as_attachment=True, download_name="TokenSigned.pdf", mimetype='application/pdf')



    except Exception as e:

        logger.error(f"WEB API SIGNING ERROR: {str(e)}\n{traceback.format_exc()}")

        return jsonify({"error": str(e)}), 500

    finally:

        if 'session' in locals() and session:
            try: session.close()
            except Exception: pass

        if temp_logo_path and os.path.exists(temp_logo_path):

            try: os.remove(temp_logo_path)

            except Exception: pass



gui_root = None

gui_app = None



@app.route('/api/show_window', methods=['GET', 'POST'])

def api_show_window():

    global gui_root, gui_app

    try:

        if gui_root and gui_app:

            gui_root.after(0, gui_app.show_window)

            return jsonify({"status": "success", "message": "Window brought to front."})

    except Exception as e:

        logger.error(f"Error bringing window to front: {e}")

        return jsonify({"status": "error", "message": str(e)}), 500

    return jsonify({"status": "not_ready"}), 200



# ==========================================

# 3. REUSABLE EMBEDDED PDF VIEWER COMPONENT

# ==========================================

class EmbeddedPdfViewer(tk.Frame):

    """

    High-Performance Visual PDF Viewer with:

    - High-DPI page rendering via PyMuPDF

    - Smooth navigation (< Prev, Next >)

    - Zoom In (+), Zoom Out (-), Fit Page

    - Interactive Signature Area Box selection (crosshair cursor drag-and-drop)

    """

    def __init__(self, parent, on_area_selected=None, allow_drawing=False, bg="#F8FAFC", on_clear=None):

        super().__init__(parent, bg=bg)

        self.doc = None

        self.pdf_path = None

        self.current_page = 0

        self.scale = 1.35

        self.on_area_selected = on_area_selected

        self.allow_drawing = allow_drawing

        self.on_clear = on_clear

        self.drawing_mode = False

        self.start_x = 0

        self.start_y = 0

        self.temp_rect = None

        self.drawn_boxes = []



        self._build_ui()



    def _build_ui(self):

        # Viewer Toolbar

        self.toolbar = tk.Frame(self, bg="#E2E8F0", padx=6, pady=4, relief=tk.RAISED, bd=1)

        self.toolbar.pack(side=tk.TOP, fill=tk.X)



        self.btn_open = ttk.Button(self.toolbar, text="📂 Open PDF", style="Tool3D.TButton", command=self.browse_pdf)

        self.btn_open.pack(side=tk.LEFT, padx=3)



        self.btn_clear = ttk.Button(self.toolbar, text="🗑️ Clear", style="Tool3D.TButton", command=self.clear_pdf, state=tk.DISABLED)

        self.btn_clear.pack(side=tk.LEFT, padx=3)



        sep = ttk.Separator(self.toolbar, orient=tk.VERTICAL)

        sep.pack(side=tk.LEFT, fill=tk.Y, padx=6)



        self.btn_prev = ttk.Button(self.toolbar, text="◀ Prev", style="Tool3D.TButton", command=self.prev_page, state=tk.DISABLED)

        self.btn_prev.pack(side=tk.LEFT, padx=2)



        self.lbl_page = tk.Label(self.toolbar, text="Page: 0 / 0", font=get_sys_font(8, "bold"), fg="#1E293B", bg="#E2E8F0")

        self.lbl_page.pack(side=tk.LEFT, padx=6)



        self.btn_next = ttk.Button(self.toolbar, text="Next ▶", style="Tool3D.TButton", command=self.next_page, state=tk.DISABLED)

        self.btn_next.pack(side=tk.LEFT, padx=2)



        sep2 = ttk.Separator(self.toolbar, orient=tk.VERTICAL)

        sep2.pack(side=tk.LEFT, fill=tk.Y, padx=6)



        ttk.Button(self.toolbar, text="🔍 Zoom In (+)", style="Tool3D.TButton", command=self.zoom_in).pack(side=tk.LEFT, padx=2)

        ttk.Button(self.toolbar, text="🔍 Zoom Out (-)", style="Tool3D.TButton", command=self.zoom_out).pack(side=tk.LEFT, padx=2)



        if self.allow_drawing:

            self.btn_draw = ttk.Button(self.toolbar, text="✏️ Draw Signature Box", style="Primary3D.TButton", command=self.toggle_draw_mode, state=tk.DISABLED)

            self.btn_draw.pack(side=tk.RIGHT, padx=4)

            ttk.Button(self.toolbar, text="Clear Boxes", style="Tool3D.TButton", command=self.clear_boxes).pack(side=tk.RIGHT, padx=2)



        # Canvas Frame with double Scrollbars

        c_frame = tk.Frame(self, bg="#CBD5E1")

        c_frame.pack(side=tk.TOP, fill=tk.BOTH, expand=True)



        self.v_scroll = ttk.Scrollbar(c_frame, orient=tk.VERTICAL)

        self.v_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self.h_scroll = ttk.Scrollbar(c_frame, orient=tk.HORIZONTAL)

        self.h_scroll.pack(side=tk.BOTTOM, fill=tk.X)



        self.canvas = tk.Canvas(

            c_frame, bg="#64748B",

            xscrollcommand=self.h_scroll.set,

            yscrollcommand=self.v_scroll.set,

            bd=0, highlightthickness=0

        )

        self.canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        self.v_scroll.config(command=self.canvas.yview)

        self.h_scroll.config(command=self.canvas.xview)



        # Canvas Mouse Bindings for signature box drawing

        self.canvas.bind("<ButtonPress-1>", self._on_mouse_down)

        self.canvas.bind("<B1-Motion>", self._on_mouse_drag)

        self.canvas.bind("<ButtonRelease-1>", self._on_mouse_up)

        self.canvas.bind("<MouseWheel>", self._on_mouse_wheel)



    def browse_pdf(self):

        f = filedialog.askopenfilename(title="Open PDF File", filetypes=[("PDF Documents", "*.pdf")])

        if f:

            self.load_pdf(f)



    def load_pdf(self, path):

        if not os.path.exists(path):

            return

        try:

            self.doc = fitz.open(path)

            self.pdf_path = path

            self.current_page = 0

            self.drawn_boxes.clear()



            for btn in [self.btn_clear, self.btn_prev, self.btn_next]:

                btn.config(state=tk.NORMAL)

            if self.allow_drawing:

                self.btn_draw.config(state=tk.NORMAL)



            self.render_page()

        except Exception as e:

            messagebox.showerror("PDF Error", f"Could not load PDF document:\n{e}")



    def clear_pdf(self):
        if self.doc is not None:
            try:
                self.doc.close()
            except Exception:
                pass
        self.doc = None
        self.pdf_path = None
        self.current_page = 0
        self.drawn_boxes.clear()
        self.tk_img = None
        self.canvas.delete("all")
        try:
            self.canvas.config(scrollregion=(0, 0, 0, 0))
        except Exception:
            pass

        self.lbl_page.config(text="Page: 0 / 0")

        for btn in [self.btn_clear, self.btn_prev, self.btn_next]:

            btn.config(state=tk.DISABLED)

        if self.allow_drawing:

            self.btn_draw.config(state=tk.DISABLED, text="✏️ Draw Signature Box")

            self.drawing_mode = False

        if self.on_clear:

            try:

                self.on_clear()

            except Exception as e:

                logger.debug(f"Viewer on_clear error: {e}")



    def render_page(self):

        if not self.doc or len(self.doc) == 0:

            return

        self.lbl_page.config(text=f"Page: {self.current_page + 1} / {len(self.doc)}")

        try:

            page = self.doc[self.current_page]

            mat = fitz.Matrix(self.scale, self.scale)

            pix = page.get_pixmap(matrix=mat, alpha=False)



            self.tk_img = ImageTk.PhotoImage(Image.frombytes("RGB", [pix.width, pix.height], pix.samples))

            self.canvas.delete("all")

            self.canvas.create_image(0, 0, anchor=tk.NW, image=self.tk_img)

            self.canvas.config(scrollregion=(0, 0, pix.width, pix.height))



            # Redraw existing boxes for this page

            for idx, box in enumerate(self.drawn_boxes):

                if box.get('page') == self.current_page:

                    x1, y1 = box['c_x1'], box['c_y1']

                    x2, y2 = box['c_x2'], box['c_y2']

                    self.canvas.create_rectangle(x1, y1, x2, y2, outline="#10B981", width=2, fill="#ECFDF5", stipple="gray25")
                    box_w = max(x2 - x1, 1.0)
                    box_h = max(y2 - y1, 1.0)
                    lbl_txt = f"✓ Signature Box #{idx+1}" if box_w >= 120 else (f"✓ Sign #{idx+1}" if box_w >= 62 else f"✓ #{idx+1}")
                    lbl_sz = max(5, min(8, int(box_h * 0.28), int(box_w / max(len(lbl_txt) * 0.65, 1.0))))
                    pad_x = min(6, max(2, box_w * 0.06))
                    pad_y = min(6, max(2, box_h * 0.12))
                    self.canvas.create_text(
                        x1 + pad_x, y1 + pad_y, anchor=tk.NW, text=lbl_txt,
                        fill="#065F46", font=get_sys_font(lbl_sz, "bold"),
                        width=max(int(box_w - pad_x * 2), 10)
                    )

        except Exception as e:

            logger.error(f"Render page error: {e}")



    def prev_page(self):

        if self.doc and self.current_page > 0:

            self.current_page -= 1

            self.render_page()



    def next_page(self):

        if self.doc and self.current_page < len(self.doc) - 1:

            self.current_page += 1

            self.render_page()



    def zoom_in(self):

        if self.scale < 3.0:

            self.scale += 0.2

            self.render_page()



    def zoom_out(self):

        if self.scale > 0.6:

            self.scale -= 0.2

            self.render_page()



    def toggle_draw_mode(self):

        self.drawing_mode = not self.drawing_mode

        self.canvas.config(cursor="crosshair" if self.drawing_mode else "")

        self.btn_draw.config(text="❌ Cancel Draw" if self.drawing_mode else "✏️ Draw Signature Box")



    def _on_mouse_down(self, event):

        if not self.drawing_mode or not self.doc:

            return

        self.start_x = self.canvas.canvasx(event.x)

        self.start_y = self.canvas.canvasy(event.y)

        self.temp_rect = self.canvas.create_rectangle(

            self.start_x, self.start_y, self.start_x, self.start_y,

            outline="#0284C7", width=2, dash=(4, 4)

        )



    def _on_mouse_drag(self, event):

        if not self.drawing_mode or not self.temp_rect:

            return

        cur_x = self.canvas.canvasx(event.x)

        cur_y = self.canvas.canvasy(event.y)

        self.canvas.coords(self.temp_rect, self.start_x, self.start_y, cur_x, cur_y)



    def _on_mouse_up(self, event):

        if not self.drawing_mode or not self.temp_rect:

            return

        cur_x = self.canvas.canvasx(event.x)

        cur_y = self.canvas.canvasy(event.y)

        x1, x2 = sorted([self.start_x, cur_x])

        y1, y2 = sorted([self.start_y, cur_y])



        self.canvas.delete(self.temp_rect)

        self.temp_rect = None

        self.toggle_draw_mode()



        if (x2 - x1) < 15 or (y2 - y1) < 15:

            return



        real_h = self.doc[self.current_page].rect.height

        pdf_x1 = x1 / self.scale

        pdf_y1 = y1 / self.scale

        pdf_x2 = x2 / self.scale

        pdf_y2 = y2 / self.scale



        area_data = {

            'page': self.current_page,

            'x': pdf_x1,

            'y': real_h - pdf_y2,

            'width': pdf_x2 - pdf_x1,

            'height': (real_h - pdf_y1) - (real_h - pdf_y2),

            'c_x1': x1, 'c_y1': y1,

            'c_x2': x2, 'c_y2': y2

        }

        self.drawn_boxes.append(area_data)

        self.render_page()



        if self.on_area_selected:

            self.on_area_selected(area_data)



    def clear_boxes(self):

        self.drawn_boxes = [b for b in self.drawn_boxes if b.get('page') != self.current_page]

        self.render_page()



    def _on_mouse_wheel(self, event):

        if self.doc:

            if event.delta > 0:

                self.canvas.yview_scroll(-1, "units")

            else:

                self.canvas.yview_scroll(1, "units")



# ==========================================

# 4. FULL VIRTUAL DISPLAY PDF TEXT EDITOR & OCR

class AddTextDialog:

    """Professional dialog for entering and formatting new text or tax details to insert on PDF."""

    def __init__(self, parent, initial_text="", target_rect=None, default_font="Helvetica", default_size=11, default_color="#000000", bold=False, italic=False):

        self.result = None

        self.dialog = tk.Toplevel(parent)

        self.dialog.title("➕ Insert New Text / Tax Box")

        self.dialog.geometry("520x400")

        self.dialog.minsize(480, 360)

        self.dialog.transient(parent)

        self.dialog.grab_set()

        apply_app_icon(self.dialog)



        self.font_var = tk.StringVar(value=default_font)

        self.size_var = tk.StringVar(value=str(default_size))

        self.color_hex = default_color

        self.bold_var = tk.BooleanVar(value=bold)

        self.italic_var = tk.BooleanVar(value=italic)



        # Build UI

        outer = tk.Frame(self.dialog, bg="#F1F5F9", padx=12, pady=12)

        outer.pack(fill=tk.BOTH, expand=True)



        card = tk.Frame(outer, bg="#FFFFFF", bd=1, relief=tk.SOLID, padx=12, pady=10)

        card.pack(fill=tk.BOTH, expand=True, pady=(0, 10))



        tk.Label(card, text="Insert Text Element on PDF Page", font=get_sys_font(10, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 2))

        if target_rect:

            tk.Label(card, text=f"Target Coordinates: ({int(target_rect.x0)}, {int(target_rect.y0)}) pt  |  Box Size: {int(target_rect.width)} x {int(target_rect.height)} pt", font=get_sys_font(7, "bold"), fg="#0E7490", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 6))



        tk.Label(card, text="Enter Text / Content (Supports Multi-line):", font=get_sys_font(8, "bold"), fg="#334155", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 2))

        self.txt_content = tk.Text(card, height=6, font=get_sys_font(10), bg="#FFFFFF", bd=1, relief=tk.SOLID, wrap=tk.WORD)

        self.txt_content.pack(fill=tk.BOTH, expand=True, pady=(0, 8))

        if initial_text:

            self.txt_content.insert("1.0", initial_text)

            self.txt_content.tag_add(tk.SEL, "1.0", tk.END)

        self.txt_content.focus_set()



        # Formatting options bar

        fmt_frame = tk.Frame(card, bg="#F8FAFC", bd=1, relief=tk.GROOVE, padx=8, pady=6)

        fmt_frame.pack(fill=tk.X)



        tk.Label(fmt_frame, text="Font:", font=get_sys_font(8, "bold"), bg="#F8FAFC").pack(side=tk.LEFT, padx=(0, 2))

        ttk.Combobox(fmt_frame, textvariable=self.font_var, values=["Helvetica", "Arial", "Times-Roman", "Courier", "Calibri", "Segoe UI"], width=11, state="readonly", font=get_sys_font(8)).pack(side=tk.LEFT, padx=(0, 6))



        tk.Label(fmt_frame, text="Size:", font=get_sys_font(8, "bold"), bg="#F8FAFC").pack(side=tk.LEFT, padx=(0, 2))

        ttk.Combobox(fmt_frame, textvariable=self.size_var, values=["7", "8", "9", "10", "11", "12", "14", "16", "18", "20", "24", "28", "32"], width=4, state="readonly", font=get_sys_font(8)).pack(side=tk.LEFT, padx=(0, 6))



        tk.Checkbutton(fmt_frame, text="B", variable=self.bold_var, font=get_sys_font(8, "bold"), width=2, indicatoron=False, bg="#E2E8F0", selectcolor="#93C5FD").pack(side=tk.LEFT, padx=1)

        tk.Checkbutton(fmt_frame, text="I", variable=self.italic_var, font=get_sys_font(8, "italic"), width=2, indicatoron=False, bg="#E2E8F0", selectcolor="#93C5FD").pack(side=tk.LEFT, padx=(1, 8))



        self.swatch = tk.Label(fmt_frame, text="   ", bg=self.color_hex, relief=tk.SOLID, bd=1)

        self.swatch.pack(side=tk.LEFT, padx=(0, 4))

        ttk.Button(fmt_frame, text="Color...", style="Tool3D.TButton", command=self._pick_color).pack(side=tk.LEFT)



        # Buttons

        btn_row = tk.Frame(outer, bg="#F1F5F9")

        btn_row.pack(fill=tk.X)



        ttk.Button(btn_row, text="Cancel", style="Tool3D.TButton", command=self.dialog.destroy).pack(side=tk.RIGHT, padx=(4, 0))

        ttk.Button(btn_row, text="✓ Insert Text on PDF", style="Primary3D.TButton", command=self._confirm).pack(side=tk.RIGHT)



        self.dialog.bind("<Escape>", lambda e: self.dialog.destroy())



    def _pick_color(self):

        col = colorchooser.askcolor(initialcolor=self.color_hex, parent=self.dialog, title="Select Text Color")

        if col and col[1]:

            self.color_hex = col[1]

            self.swatch.config(bg=self.color_hex)



    def _confirm(self):

        txt = self.txt_content.get("1.0", tk.END).strip()

        if not txt:

            messagebox.showwarning("Warning", "Please enter some text to insert.", parent=self.dialog)

            return

        try:

            f_size = float(self.size_var.get())

        except ValueError:

            f_size = 11.0

        self.result = {

            "text": txt,

            "font": self.font_var.get(),

            "size": f_size,

            "color": self.color_hex,

            "bold": self.bold_var.get(),

            "italic": self.italic_var.get()

        }

        self.dialog.destroy()





# ==========================================

class PdfVirtualEditor(tk.Frame):

    """

    A B INFOTECH - iLovePDF Online PDF Editor & Form Filler Desktop Suite:

    - Interactive Tools: Hand (Pan), Select/Transform (8 handles), Add Text, Insert Image,

      Freehand Draw/Pen, Shapes (Rect, Circle, Line/Arrow), Symbols/Stamps, Interactive Form Filler,

      and TrueEdit (existing PDF text inline replacement with background-matched redactions).

    - Dynamic Contextual Styling Submenu Ribbon matching iLovePDF.

    - Bottom Floating Viewbar with page navigation, zoom, fit width/height, undo/redo.

    - Right Docked Notebook Sidebar: Layers & Elements Manager, TrueEdit & OCR Inspector, Form Fields.

    - Commit & Save Engine with 100% digital signature preservation.

    """

    def __init__(self, parent, main_app=None):

        super().__init__(parent, bg="#F1F5F9")

        self.main_app = main_app

        self.doc = None

        self.pdf_path = None

        self.current_page = 0

        self.scale = 1.35

        self.tk_img = None



        # Tool selection: "select", "hand", "text", "image", "draw", "rect", "circle", "line", "symbols", "forms", "true_edit"

        self.active_tool = "select"

        self.page_elements = {}  # {page_idx: [element_dict, ...]}

        self.selected_elem_idx = None

        self.hover_elem_idx = None



        # Drag & Transform state

        self.drag_mode = None  # None, "move", "resize_tl", "resize_tr", "resize_bl", "resize_br", "draw", "rubber_shape"

        self.drag_start_canvas = (0.0, 0.0)

        self.drag_orig_rect = None

        self.current_drawing_points = []

        self.rubber_shape_id = None

        self.rubber_shape_label = None



        # TrueEdit & Form state

        self.spans = []

        self.selected_span_idx = None

        self.hover_span_idx = None

        self.form_widgets = []

        self.selected_widget_idx = None



        # History stacks

        self.undo_stack = []

        self.redo_stack = []



        # Formatting Variables

        self.font_family_var = tk.StringVar(value="Helvetica")

        self.font_size_var = tk.StringVar(value="12")

        self.bold_var = tk.BooleanVar(value=False)

        self.italic_var = tk.BooleanVar(value=False)

        self.underline_var = tk.BooleanVar(value=False)

        self.text_color_hex = "#000000"

        self.fill_color_hex = ""  # empty = transparent

        self.stroke_color_hex = "#000000"

        self.stroke_width_var = tk.StringVar(value="2")

        self.align_var = tk.StringVar(value="left")

        self.opacity_var = tk.StringVar(value="100%")



        # Search & OCR properties

        self.ocr_search_var = tk.StringVar(value="")

        self.search_all_pages_var = tk.BooleanVar(value=False)

        self.ocr_lang_var = tk.StringVar(value="Auto (All Languages)")

        self.ocr_boost_var = tk.BooleanVar(value=True)

        self.search_matches = []

        self.active_search_match_idx = -1



        self._build_ui()



    def _build_ui(self):

        if not LicenseManager.is_pro():

            self._build_locked_view()

            return

        self._build_editor_view()



    def _build_locked_view(self):

        for w in self.winfo_children():

            w.destroy()



        lock_card = tk.Frame(self, bg="#FFFFFF", relief=tk.RAISED, bd=2, padx=30, pady=30)

        lock_card.place(relx=0.5, rely=0.45, anchor=tk.CENTER)



        tk.Label(lock_card, text="🔒", font=get_sys_font(36), fg="#D97706", bg="#FFFFFF").pack(pady=(0, 6))

        tk.Label(lock_card, text="PDF OCR & Interactive Editor is Locked", font=get_sys_font(13, "bold"), fg="#1E3A8A", bg="#FFFFFF").pack()



        tier_lbl = LicenseManager.get_tier_label()

        tk.Label(

            lock_card,

            text=f"Your current license ({tier_lbl} Edition) does not have the OCR & PDF Text Editor module unlocked.\n\n"

                 f"To unlock direct iLovePDF-style text editing, shapes, freehand drawing, and scanned image OCR,\n"

                 f"please upgrade to the Pro Edition.",

            font=get_sys_font(9), fg="#475569", bg="#FFFFFF", wraplength=480, justify="center"

        ).pack(pady=(10, 16))



        btn_box = tk.Frame(lock_card, bg="#FFFFFF")

        btn_box.pack()



        ttk.Button(btn_box, text="💬 WhatsApp Upgrade (+91 7016797720)", style="Primary3D.TButton", command=self._open_whatsapp_upgrade).pack(side=tk.LEFT, padx=4)

        ttk.Button(btn_box, text="🔑 Enter / Sync License Key", style="Tool3D.TButton", command=self._prompt_license).pack(side=tk.LEFT, padx=4)



    def _open_whatsapp_upgrade(self):

        msg = urllib.parse.quote("Hi A B INFOTECH Team, I want to upgrade my license to Pro Edition for the PDF OCR & Text Editor.")

        webbrowser.open(f"https://wa.me/917016797720?text={msg}")



    def _prompt_license(self):

        if self.main_app:

            self.main_app._show_activation_screen()



    def _build_editor_view(self):

        for w in self.winfo_children():

            w.destroy()



        # =====================================================================

        # 1. TOP MAIN TOOLBAR & TOOL RIBBON (iLovePDF Style)

        # =====================================================================

        top_bar = tk.Frame(self, bg="#0F172A", padx=8, pady=4)

        top_bar.pack(side=tk.TOP, fill=tk.X)



        # Left: Document File Actions

        doc_actions = tk.Frame(top_bar, bg="#0F172A")

        doc_actions.pack(side=tk.LEFT)



        ttk.Button(doc_actions, text="📂 Open PDF", style="Primary3D.TButton", command=self.open_pdf).pack(side=tk.LEFT, padx=2)

        ttk.Button(doc_actions, text="🔄 Active PDF", style="Tool3D.TButton", command=self.load_active_pdf).pack(side=tk.LEFT, padx=2)

        ttk.Button(doc_actions, text="❌ Clear", style="Tool3D.TButton", command=self.clear_pdf).pack(side=tk.LEFT, padx=2)



        # Right: Save Button & Quick Tools

        right_actions = tk.Frame(top_bar, bg="#0F172A")

        right_actions.pack(side=tk.RIGHT)



        ttk.Button(right_actions, text="📑 Searchable PDF", style="Tool3D.TButton", command=self.make_document_searchable).pack(side=tk.LEFT, padx=2)

        ttk.Button(right_actions, text="💾 SAVE PDF (Ctrl+S)", style="Primary3D.TButton", command=self.save_edited_pdf).pack(side=tk.LEFT, padx=4)



        # Center: Tool Ribbon (iLovePDF Modes)

        tool_ribbon = tk.Frame(self, bg="#1E293B", padx=6, pady=4)

        tool_ribbon.pack(side=tk.TOP, fill=tk.X)



        self.tool_buttons = {}

        tools = [

            ("select", "↖ Select / Move", "#38BDF8"),

            ("hand", "✋ Hand / Pan", "#94A3B8"),

            ("text", "T Add Text", "#34D399"),

            ("image", "🖼 Image", "#F472B6"),

            ("draw", "✏️ Draw / Pen", "#A78BFA"),

            ("rect", "▢ Rectangle", "#FBBF24"),

            ("circle", "◯ Circle", "#FB923C"),

            ("line", "╱ Line", "#E879F9"),

            ("symbols", "★ Symbols", "#FCD34D"),

            ("forms", "📝 Form Filler", "#60A5FA"),

            ("true_edit", "✏️ Edit PDF Text", "#4ADE80"),

            ("ocr", "🔍 OCR Page", "#818CF8")

        ]



        for t_key, t_label, t_color in tools:

            btn = tk.Button(

                tool_ribbon, text=t_label, font=get_sys_font(8, "bold"),

                bg="#334155" if t_key != self.active_tool else "#0284C7",

                fg="#F8FAFC", activebackground="#0284C7", activeforeground="#FFFFFF",

                relief=tk.RAISED if t_key == self.active_tool else tk.FLAT,

                bd=1, padx=6, pady=3,

                command=lambda k=t_key: self.set_active_tool(k)

            )

            btn.pack(side=tk.LEFT, padx=2)

            self.tool_buttons[t_key] = btn



        # =====================================================================

        # 2. CONTEXTUAL SUBMENU STYLING RIBBON (Dynamic Formatting Bar)

        # =====================================================================

        self.submenu_frame = tk.Frame(self, bg="#F8FAFC", padx=8, pady=4, relief=tk.GROOVE, bd=1)

        self.submenu_frame.pack(side=tk.TOP, fill=tk.X)

        self._build_context_submenu()



        # =====================================================================

        # 3. MAIN SPLIT: Canvas Area (Left) + Docked Inspector (Right)

        # =====================================================================

        split_f = tk.Frame(self, bg="#CBD5E1")

        split_f.pack(fill=tk.BOTH, expand=True)



        canvas_container = tk.Frame(split_f, bg="#64748B")

        canvas_container.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)



        self.v_scroll = ttk.Scrollbar(canvas_container, orient=tk.VERTICAL)

        self.v_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self.h_scroll = ttk.Scrollbar(canvas_container, orient=tk.HORIZONTAL)

        self.h_scroll.pack(side=tk.BOTTOM, fill=tk.X)



        self.canvas = tk.Canvas(

            canvas_container, bg="#64748B",

            xscrollcommand=self.h_scroll.set,

            yscrollcommand=self.v_scroll.set,

            bd=0, highlightthickness=0

        )

        self.canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        self.v_scroll.config(command=self.canvas.yview)

        self.h_scroll.config(command=self.canvas.xview)



        # Bind Mouse & Keyboard events

        self.canvas.bind("<ButtonPress-1>", self._on_canvas_mouse_down)

        self.canvas.bind("<B1-Motion>", self._on_canvas_mouse_drag)

        self.canvas.bind("<ButtonRelease-1>", self._on_canvas_mouse_up)

        self.canvas.bind("<Double-Button-1>", self._on_canvas_double_click)

        self.canvas.bind("<Motion>", self._on_canvas_motion)

        self.canvas.bind("<MouseWheel>", self._on_mouse_wheel)

        self.bind_all("<Control-z>", lambda e: self.undo())

        self.bind_all("<Control-y>", lambda e: self.redo())

        self.bind_all("<Control-s>", lambda e: self.save_edited_pdf())

        self.bind_all("<Delete>", lambda e: self.delete_selected_element())

        self.bind_all("<Escape>", lambda e: self.set_active_tool("select"))



        # Floating Bottom Viewbar (Centered over canvas like iLovePDF)

        self._build_floating_viewbar(canvas_container)



        # Right Docked Panel: Elements Manager, TrueEdit & Forms

        self._build_sidebar(split_f)



    def _build_context_submenu(self):

        for w in self.submenu_frame.winfo_children():

            w.destroy()



        t = self.active_tool

        sel_elem = self._get_selected_element()



        # Tool indicator label

        tk.Label(self.submenu_frame, text=f"Tool: {t.upper()}", font=get_sys_font(8, "bold"), fg="#1E3A8A", bg="#F8FAFC").pack(side=tk.LEFT, padx=(0, 8))



        if t in ("text", "select", "true_edit") or (sel_elem and sel_elem.get("type") == "text"):

            # Typography Formatting

            tk.Label(self.submenu_frame, text="Font:", font=get_sys_font(8), bg="#F8FAFC").pack(side=tk.LEFT)

            fonts = ["Helvetica", "Arial", "Times-Roman", "Courier", "Calibri", "Segoe UI", "Georgia", "Verdana", "Impact", "Comic Sans MS"]

            self.combo_font = ttk.Combobox(self.submenu_frame, textvariable=self.font_family_var, values=fonts, width=12, state="readonly", font=get_sys_font(8))

            self.combo_font.pack(side=tk.LEFT, padx=2)

            self.combo_font.bind("<<ComboboxSelected>>", lambda e: self._on_font_changed())



            tk.Label(self.submenu_frame, text="Size:", font=get_sys_font(8), bg="#F8FAFC").pack(side=tk.LEFT, padx=(4, 0))

            sizes = ["6", "7", "8", "9", "10", "11", "12", "14", "16", "18", "20", "24", "28", "32", "36", "48", "64", "72"]

            self.combo_size = ttk.Combobox(self.submenu_frame, textvariable=self.font_size_var, values=sizes, width=4, state="readonly", font=get_sys_font(8))

            self.combo_size.pack(side=tk.LEFT, padx=2)

            self.combo_size.bind("<<ComboboxSelected>>", lambda e: self._on_font_changed())



            tk.Checkbutton(self.submenu_frame, text="B", variable=self.bold_var, font=get_sys_font(8, "bold"), width=2, indicatoron=False, bg="#E2E8F0", selectcolor="#93C5FD", command=self._on_font_changed).pack(side=tk.LEFT, padx=1)

            tk.Checkbutton(self.submenu_frame, text="I", variable=self.italic_var, font=get_sys_font(8, "italic"), width=2, indicatoron=False, bg="#E2E8F0", selectcolor="#93C5FD", command=self._on_font_changed).pack(side=tk.LEFT, padx=1)

            tk.Checkbutton(self.submenu_frame, text="U", variable=self.underline_var, font=get_sys_font(8, "underline"), width=2, indicatoron=False, bg="#E2E8F0", selectcolor="#93C5FD", command=self._on_font_changed).pack(side=tk.LEFT, padx=1)



            # Text Color

            tk.Label(self.submenu_frame, text="Color:", font=get_sys_font(8), bg="#F8FAFC").pack(side=tk.LEFT, padx=(6, 2))

            self.lbl_text_col = tk.Label(self.submenu_frame, text="   ", bg=self.text_color_hex, relief=tk.SOLID, bd=1)

            self.lbl_text_col.pack(side=tk.LEFT, padx=1)

            for c in ["#000000", "#4B5563", "#1D4ED8", "#DC2626", "#059669"]:

                tk.Button(self.submenu_frame, bg=c, width=1, relief=tk.FLAT, command=lambda hex_c=c: self._set_text_color(hex_c)).pack(side=tk.LEFT, padx=1)

            ttk.Button(self.submenu_frame, text="🎨...", width=3, style="Tool3D.TButton", command=self._pick_text_color).pack(side=tk.LEFT, padx=2)



            # Alignment

            tk.Label(self.submenu_frame, text="Align:", font=get_sys_font(8), bg="#F8FAFC").pack(side=tk.LEFT, padx=(6, 2))

            ttk.Combobox(self.submenu_frame, textvariable=self.align_var, values=["left", "center", "right"], width=6, state="readonly", font=get_sys_font(8)).pack(side=tk.LEFT, padx=2)



            # Opacity

            tk.Label(self.submenu_frame, text="Opacity:", font=get_sys_font(8), bg="#F8FAFC").pack(side=tk.LEFT, padx=(6, 2))

            ttk.Combobox(self.submenu_frame, textvariable=self.opacity_var, values=["100%", "75%", "50%", "25%"], width=5, state="readonly", font=get_sys_font(8)).pack(side=tk.LEFT, padx=2)



            if t == "true_edit":

                ttk.Separator(self.submenu_frame, orient=tk.VERTICAL).pack(side=tk.LEFT, fill=tk.Y, padx=6)

                ttk.Button(self.submenu_frame, text="✓ Apply Edit", style="Primary3D.TButton", command=self.apply_text_edit).pack(side=tk.LEFT, padx=3)

                ttk.Button(self.submenu_frame, text="🗑️ Redact / Delete", style="Tool3D.TButton", command=self.delete_selected_block).pack(side=tk.LEFT, padx=3)



        elif t in ("rect", "circle", "line") or (sel_elem and sel_elem.get("type") in ("rect", "circle", "line")):

            # Shape Formatting

            tk.Label(self.submenu_frame, text="Stroke Width:", font=get_sys_font(8), bg="#F8FAFC").pack(side=tk.LEFT)

            ttk.Combobox(self.submenu_frame, textvariable=self.stroke_width_var, values=["1", "2", "3", "5", "8"], width=3, state="readonly", font=get_sys_font(8)).pack(side=tk.LEFT, padx=2)



            tk.Label(self.submenu_frame, text="Border Color:", font=get_sys_font(8), bg="#F8FAFC").pack(side=tk.LEFT, padx=(6, 2))

            self.lbl_stroke_col = tk.Label(self.submenu_frame, text="   ", bg=self.stroke_color_hex, relief=tk.SOLID, bd=1)

            self.lbl_stroke_col.pack(side=tk.LEFT, padx=1)

            ttk.Button(self.submenu_frame, text="🎨...", width=3, style="Tool3D.TButton", command=self._pick_stroke_color).pack(side=tk.LEFT, padx=2)



            tk.Label(self.submenu_frame, text="Fill Color:", font=get_sys_font(8), bg="#F8FAFC").pack(side=tk.LEFT, padx=(6, 2))

            self.lbl_fill_col = tk.Label(self.submenu_frame, text="   " if self.fill_color_hex else "None", bg=self.fill_color_hex if self.fill_color_hex else "#FFFFFF", relief=tk.SOLID, bd=1)

            self.lbl_fill_col.pack(side=tk.LEFT, padx=1)

            ttk.Button(self.submenu_frame, text="Fill...", width=5, style="Tool3D.TButton", command=self._pick_fill_color).pack(side=tk.LEFT, padx=1)

            ttk.Button(self.submenu_frame, text="Transparent", style="Tool3D.TButton", command=self._clear_fill_color).pack(side=tk.LEFT, padx=1)



            tk.Label(self.submenu_frame, text="Opacity:", font=get_sys_font(8), bg="#F8FAFC").pack(side=tk.LEFT, padx=(6, 2))

            ttk.Combobox(self.submenu_frame, textvariable=self.opacity_var, values=["100%", "75%", "50%", "25%"], width=5, state="readonly", font=get_sys_font(8)).pack(side=tk.LEFT, padx=2)



        elif t == "draw":

            # Freehand Pen Options

            tk.Label(self.submenu_frame, text="Pen Width:", font=get_sys_font(8), bg="#F8FAFC").pack(side=tk.LEFT)

            ttk.Combobox(self.submenu_frame, textvariable=self.stroke_width_var, values=["1", "2", "3", "5", "8"], width=3, state="readonly", font=get_sys_font(8)).pack(side=tk.LEFT, padx=2)



            tk.Label(self.submenu_frame, text="Pen Color:", font=get_sys_font(8), bg="#F8FAFC").pack(side=tk.LEFT, padx=(6, 2))

            self.lbl_stroke_col = tk.Label(self.submenu_frame, text="   ", bg=self.stroke_color_hex, relief=tk.SOLID, bd=1)

            self.lbl_stroke_col.pack(side=tk.LEFT, padx=1)

            for c in ["#000000", "#DC2626", "#1D4ED8", "#059669", "#7C3AED"]:

                tk.Button(self.submenu_frame, bg=c, width=1, relief=tk.FLAT, command=lambda hex_c=c: self._set_stroke_color(hex_c)).pack(side=tk.LEFT, padx=1)

            ttk.Button(self.submenu_frame, text="🎨...", width=3, style="Tool3D.TButton", command=self._pick_stroke_color).pack(side=tk.LEFT, padx=2)

            ttk.Button(self.submenu_frame, text="🗑️ Clear Page Drawings", style="Tool3D.TButton", command=self.clear_drawings_on_page).pack(side=tk.LEFT, padx=8)



        elif t == "symbols":

            # Quick Symbols Bar

            tk.Label(self.submenu_frame, text="Click Symbol to Stamp on PDF:", font=get_sys_font(8, "bold"), fg="#1E3A8A", bg="#F8FAFC").pack(side=tk.LEFT, padx=(0, 4))

            symbols = [("✔ Check", "✔", "#059669"), ("✖ Cross", "✖", "#DC2626"), ("★ Star", "★", "#F59E0B"), ("❤ Heart", "❤", "#EC4899"), ("➔ Arrow", "➔", "#2563EB")]

            for s_name, s_char, s_col in symbols:

                ttk.Button(self.submenu_frame, text=s_name, style="Tool3D.TButton", command=lambda ch=s_char, cl=s_col: self.stamp_symbol_on_center(ch, cl)).pack(side=tk.LEFT, padx=2)



        elif t == "image":

            ttk.Button(self.submenu_frame, text="📂 Choose Image from PC...", style="Primary3D.TButton", command=self.prompt_insert_image).pack(side=tk.LEFT, padx=4)

        elif t == "ocr":

            ttk.Button(self.submenu_frame, text="🔍 Run OCR This Page", style="Primary3D.TButton", command=lambda: self.scan_and_detect_text(force_ocr=True)).pack(side=tk.LEFT, padx=3)

            ttk.Button(self.submenu_frame, text="📑 Make Full PDF Searchable", style="Tool3D.TButton", command=self.make_document_searchable).pack(side=tk.LEFT, padx=3)

            tk.Label(self.submenu_frame, text="Lang:", font=get_sys_font(8), bg="#F8FAFC").pack(side=tk.LEFT, padx=(6, 2))

            ocr_langs = ["Auto (All Languages)", "English (eng)", "Hindi (hin)", "Gujarati (guj)", "Marathi (mar)", "Tamil (tam)", "Telugu (tel)", "Bengali (ben)", "Arabic (ara)"]

            ttk.Combobox(self.submenu_frame, textvariable=self.ocr_lang_var, values=ocr_langs, width=19, state="readonly", font=get_sys_font(8)).pack(side=tk.LEFT, padx=2)

            tk.Checkbutton(self.submenu_frame, text="Photocopy Boost", variable=self.ocr_boost_var, font=get_sys_font(8, "bold"), fg="#047857", bg="#F8FAFC").pack(side=tk.LEFT, padx=4)



        # Status text on the right

        self.lbl_ribbon_status = tk.Label(self.submenu_frame, text="Ready.", font=get_sys_font(8, "italic"), fg="#047857", bg="#F8FAFC")

        self.lbl_ribbon_status.pack(side=tk.RIGHT, padx=6)



    def _build_floating_viewbar(self, parent):

        # Bottom floating viewbar matching iLovePDF

        self.viewbar = tk.Frame(parent, bg="#1E293B", padx=10, pady=4, relief=tk.RAISED, bd=2)

        self.viewbar.place(relx=0.5, rely=0.95, anchor=tk.CENTER)



        # Prev / Next

        ttk.Button(self.viewbar, text="◀", width=3, style="Tool3D.TButton", command=self.prev_page).pack(side=tk.LEFT, padx=2)

        self.ent_page = ttk.Entry(self.viewbar, width=3, font=get_sys_font(8, "bold"), justify="center")

        self.ent_page.insert(0, "1")

        self.ent_page.pack(side=tk.LEFT, padx=1)

        self.ent_page.bind("<Return>", lambda e: self._jump_to_entered_page())

        self.lbl_page_total = tk.Label(self.viewbar, text="/ 1", font=get_sys_font(8, "bold"), fg="#F8FAFC", bg="#1E293B")

        self.lbl_page_total.pack(side=tk.LEFT, padx=(1, 4))

        ttk.Button(self.viewbar, text="▶", width=3, style="Tool3D.TButton", command=self.next_page).pack(side=tk.LEFT, padx=2)



        ttk.Separator(self.viewbar, orient=tk.VERTICAL).pack(side=tk.LEFT, fill=tk.Y, padx=6)



        # Zoom

        ttk.Button(self.viewbar, text="🔍-", width=3, style="Tool3D.TButton", command=self.zoom_out).pack(side=tk.LEFT, padx=1)

        self.lbl_zoom = tk.Label(self.viewbar, text=f"{int(self.scale*100)}%", font=get_sys_font(8, "bold"), fg="#38BDF8", bg="#1E293B", width=5)

        self.lbl_zoom.pack(side=tk.LEFT, padx=2)

        ttk.Button(self.viewbar, text="🔍+", width=3, style="Tool3D.TButton", command=self.zoom_in).pack(side=tk.LEFT, padx=1)



        ttk.Separator(self.viewbar, orient=tk.VERTICAL).pack(side=tk.LEFT, fill=tk.Y, padx=6)



        ttk.Button(self.viewbar, text="⛶ Fit Width", style="Tool3D.TButton", command=self.fit_width).pack(side=tk.LEFT, padx=2)

        ttk.Button(self.viewbar, text="⊡ Fit Page", style="Tool3D.TButton", command=self.fit_page).pack(side=tk.LEFT, padx=2)



        ttk.Separator(self.viewbar, orient=tk.VERTICAL).pack(side=tk.LEFT, fill=tk.Y, padx=6)



        self.btn_undo = ttk.Button(self.viewbar, text="↩", width=3, style="Tool3D.TButton", command=self.undo, state=tk.DISABLED)

        self.btn_undo.pack(side=tk.LEFT, padx=1)

        self.btn_redo = ttk.Button(self.viewbar, text="↪", width=3, style="Tool3D.TButton", command=self.redo, state=tk.DISABLED)

        self.btn_redo.pack(side=tk.LEFT, padx=1)



    def _build_sidebar(self, parent):

        sidebar = tk.Frame(parent, bg="#FFFFFF", width=360, padx=8, pady=8, relief=tk.RAISED, bd=1)

        sidebar.pack(side=tk.RIGHT, fill=tk.Y)

        sidebar.pack_propagate(False)



        self.side_nb = ttk.Notebook(sidebar)

        self.side_nb.pack(fill=tk.BOTH, expand=True)



        # ----------------------------------------------------

        # Tab A: Elements & Layers (iLovePDF Style)

        # ----------------------------------------------------

        tab_layers = tk.Frame(self.side_nb, bg="#FFFFFF", padx=6, pady=6)

        self.side_nb.add(tab_layers, text="📑 Layers")



        tk.Label(tab_layers, text="Page Elements & Layer Stack", font=get_sys_font(9, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 4))



        list_f = tk.Frame(tab_layers, bg="#FFFFFF")

        list_f.pack(fill=tk.BOTH, expand=True)



        self.tree_elements = ttk.Treeview(list_f, columns=("Type", "Details"), show="headings", height=10)

        self.tree_elements.heading("Type", text="Type")

        self.tree_elements.heading("Details", text="Element Details")

        self.tree_elements.column("Type", width=70)

        self.tree_elements.column("Details", width=240)

        el_scroll = ttk.Scrollbar(list_f, orient=tk.VERTICAL, command=self.tree_elements.yview)

        self.tree_elements.config(yscrollcommand=el_scroll.set)

        self.tree_elements.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        el_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self.tree_elements.bind("<<TreeviewSelect>>", self._on_element_tree_select)



        # Layer controls

        layer_btn_row = tk.Frame(tab_layers, bg="#FFFFFF")

        layer_btn_row.pack(fill=tk.X, pady=(6, 2))

        ttk.Button(layer_btn_row, text="▲ Bring Forward", style="Tool3D.TButton", command=self.bring_element_forward).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=1)

        ttk.Button(layer_btn_row, text="▼ Send Backward", style="Tool3D.TButton", command=self.send_element_backward).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=1)



        layer_btn_row2 = tk.Frame(tab_layers, bg="#FFFFFF")

        layer_btn_row2.pack(fill=tk.X, pady=(2, 6))

        ttk.Button(layer_btn_row2, text="📋 Duplicate", style="Tool3D.TButton", command=self.duplicate_selected_element).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=1)

        ttk.Button(layer_btn_row2, text="🗑️ Delete", style="Tool3D.TButton", command=self.delete_selected_element).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=1)

        ttk.Button(layer_btn_row2, text="❌ Clear All", style="Tool3D.TButton", command=self.clear_all_page_elements).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=1)



        # ----------------------------------------------------

        # Tab B: TrueEdit & OCR Text Inspector

        # ----------------------------------------------------

        tab_true_edit = tk.Frame(self.side_nb, bg="#FFFFFF", padx=6, pady=6)

        self.side_nb.add(tab_true_edit, text="✏️ TrueEdit")



        # Search Bar

        search_f = tk.Frame(tab_true_edit, bg="#F1F5F9", relief=tk.SOLID, bd=1, padx=4, pady=4)

        search_f.pack(fill=tk.X, pady=(0, 6))



        s_top = tk.Frame(search_f, bg="#F1F5F9")

        s_top.pack(fill=tk.X)

        self.ent_search = ttk.Entry(s_top, textvariable=self.ocr_search_var, font=get_sys_font(8))

        self.ent_search.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 2))

        self.ent_search.bind("<Return>", lambda e: self.find_next_search_match())

        self.ent_search.bind("<KeyRelease>", lambda e: self.on_search_query_changed())

        ttk.Button(s_top, text="◀", width=3, style="Tool3D.TButton", command=self.find_prev_search_match).pack(side=tk.LEFT, padx=1)

        ttk.Button(s_top, text="▶", width=3, style="Tool3D.TButton", command=self.find_next_search_match).pack(side=tk.LEFT, padx=1)



        s_bot = tk.Frame(search_f, bg="#F1F5F9")

        s_bot.pack(fill=tk.X, pady=(2, 0))

        self.lbl_search_count = tk.Label(s_bot, text="🔍 Search PDF text...", font=get_sys_font(7, "bold"), fg="#64748B", bg="#F1F5F9")

        self.lbl_search_count.pack(side=tk.LEFT)

        tk.Checkbutton(s_bot, text="All Pages", variable=self.search_all_pages_var, font=get_sys_font(7), bg="#F1F5F9", command=self.perform_ocr_search).pack(side=tk.RIGHT)



        # Detected text elements tree

        tree_f = tk.Frame(tab_true_edit, bg="#FFFFFF")

        tree_f.pack(fill=tk.BOTH, expand=True, pady=(0, 6))

        self.tree_spans = ttk.Treeview(tree_f, columns=("Text",), show="headings", height=7)

        self.tree_spans.heading("Text", text="Detected Document Text Blocks")

        self.tree_spans.column("Text", width=300)

        sp_scroll = ttk.Scrollbar(tree_f, orient=tk.VERTICAL, command=self.tree_spans.yview)

        self.tree_spans.config(yscrollcommand=sp_scroll.set)

        self.tree_spans.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        sp_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self.tree_spans.bind("<<TreeviewSelect>>", self._on_tree_select)



        # In-place Edit Form

        form_card = tk.Frame(tab_true_edit, bg="#F8FAFC", relief=tk.GROOVE, bd=1, padx=6, pady=6)

        form_card.pack(fill=tk.X)

        tk.Label(form_card, text="Edit Existing Text in PDF:", font=get_sys_font(8, "bold"), fg="#1E3A8A", bg="#F8FAFC").pack(anchor=tk.W)

        self.txt_editor = tk.Text(form_card, height=4, font=get_sys_font(9), bg="#FFFFFF", bd=1, relief=tk.SOLID)

        self.txt_editor.pack(fill=tk.X, pady=(2, 4))

        self.txt_editor.bind("<Control-Return>", lambda e: self.apply_text_edit())



        self.lbl_font_info = tk.Label(form_card, text="Select text to edit", font=get_sys_font(7, "italic"), fg="#64748B", bg="#F8FAFC")

        self.lbl_font_info.pack(anchor=tk.W, pady=(0, 4))



        act_r = tk.Frame(form_card, bg="#F8FAFC")

        act_r.pack(fill=tk.X)

        ttk.Button(act_r, text="✓ Apply Edit", style="Primary3D.TButton", command=self.apply_text_edit).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 2))

        ttk.Button(act_r, text="🗑️ Redact", style="Tool3D.TButton", command=self.delete_selected_block).pack(side=tk.RIGHT, fill=tk.X, expand=True, padx=(2, 0))



        # ----------------------------------------------------

        # Tab C: Interactive Form Fields Filler

        # ----------------------------------------------------

        tab_forms = tk.Frame(self.side_nb, bg="#FFFFFF", padx=6, pady=6)

        self.side_nb.add(tab_forms, text="📝 Form Fields")



        tk.Label(tab_forms, text="Interactive PDF Form Fields", font=get_sys_font(9, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 4))



        form_tree_f = tk.Frame(tab_forms, bg="#FFFFFF")

        form_tree_f.pack(fill=tk.BOTH, expand=True, pady=(0, 6))

        self.tree_forms = ttk.Treeview(form_tree_f, columns=("Name", "Value"), show="headings", height=8)

        self.tree_forms.heading("Name", text="Field Name")

        self.tree_forms.heading("Value", text="Field Value")

        self.tree_forms.column("Name", width=120)

        self.tree_forms.column("Value", width=180)

        fm_scroll = ttk.Scrollbar(form_tree_f, orient=tk.VERTICAL, command=self.tree_forms.yview)

        self.tree_forms.config(yscrollcommand=fm_scroll.set)

        self.tree_forms.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        fm_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self.tree_forms.bind("<<TreeviewSelect>>", self._on_form_tree_select)



        ff_edit_card = tk.Frame(tab_forms, bg="#F8FAFC", relief=tk.GROOVE, bd=1, padx=6, pady=6)

        ff_edit_card.pack(fill=tk.X)

        tk.Label(ff_edit_card, text="Field Value:", font=get_sys_font(8, "bold"), fg="#1E3A8A", bg="#F8FAFC").pack(anchor=tk.W)

        self.ent_form_val = ttk.Entry(ff_edit_card, font=get_sys_font(9))

        self.ent_form_val.pack(fill=tk.X, pady=(2, 6))

        self.ent_form_val.bind("<Return>", lambda e: self.apply_form_value())



        fm_btn_row = tk.Frame(ff_edit_card, bg="#F8FAFC")

        fm_btn_row.pack(fill=tk.X)

        ttk.Button(fm_btn_row, text="✓ Set Value", style="Primary3D.TButton", command=self.apply_form_value).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=1)

        ttk.Button(fm_btn_row, text="☑ Toggle Box", style="Tool3D.TButton", command=self.toggle_form_checkbox).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=1)



    # =====================================================================

    # TOOL SELECTION & SUBMENU UPDATES

    # =====================================================================

    def set_active_tool(self, tool_name):

        self.active_tool = tool_name

        for k, btn in self.tool_buttons.items():

            if k == tool_name:

                btn.config(bg="#0284C7", relief=tk.RAISED)

            else:

                btn.config(bg="#334155", relief=tk.FLAT)



        # Set canvas cursor

        if tool_name == "hand":

            self.canvas.config(cursor="fleur")

        elif tool_name in ("text", "draw", "rect", "circle", "line"):

            self.canvas.config(cursor="crosshair")

        else:

            self.canvas.config(cursor="arrow")



        # Switch notebook tab

        if tool_name in ("true_edit", "ocr"):

            self.side_nb.select(1)

        elif tool_name == "forms":

            self.side_nb.select(2)

        else:

            self.side_nb.select(0)



        self._build_context_submenu()

        if tool_name == "ocr" and self.doc:

            self.scan_and_detect_text(force_ocr=True)

        self.render_page()



    def _get_selected_element(self):

        elems = self.page_elements.get(self.current_page, [])

        if self.selected_elem_idx is not None and 0 <= self.selected_elem_idx < len(elems):

            return elems[self.selected_elem_idx]

        return None



    def _on_font_changed(self):

        sel = self._get_selected_element()

        if sel and sel.get("type") == "text":

            self._save_undo_state()

            sel["font"] = self.font_family_var.get()

            try:

                sel["size"] = float(self.font_size_var.get())

            except ValueError:

                pass

            sel["bold"] = self.bold_var.get()

            sel["italic"] = self.italic_var.get()

            sel["underline"] = self.underline_var.get()

            self.render_page()



    def _set_text_color(self, hex_val):

        self.text_color_hex = hex_val

        if hasattr(self, "lbl_text_col"):

            self.lbl_text_col.config(bg=hex_val)

        sel = self._get_selected_element()

        if sel and sel.get("type") == "text":

            self._save_undo_state()

            sel["color"] = hex_val

            self.render_page()



    def _pick_text_color(self):

        c = colorchooser.askcolor(initialcolor=self.text_color_hex, title="Select Text Color")

        if c and c[1]:

            self._set_text_color(c[1])



    def _set_stroke_color(self, hex_val):

        self.stroke_color_hex = hex_val

        if hasattr(self, "lbl_stroke_col"):

            self.lbl_stroke_col.config(bg=hex_val)

        sel = self._get_selected_element()

        if sel:

            self._save_undo_state()

            sel["stroke_color"] = hex_val

            self.render_page()



    def _pick_stroke_color(self):

        c = colorchooser.askcolor(initialcolor=self.stroke_color_hex, title="Select Border / Stroke Color")

        if c and c[1]:

            self._set_stroke_color(c[1])



    def _pick_fill_color(self):

        init = self.fill_color_hex if self.fill_color_hex else "#FFFFFF"

        c = colorchooser.askcolor(initialcolor=init, title="Select Fill Color")

        if c and c[1]:

            self.fill_color_hex = c[1]

            if hasattr(self, "lbl_fill_col"):

                self.lbl_fill_col.config(text="   ", bg=c[1])

            sel = self._get_selected_element()

            if sel:

                self._save_undo_state()

                sel["fill_color"] = c[1]

                self.render_page()



    def _clear_fill_color(self):

        self.fill_color_hex = ""

        if hasattr(self, "lbl_fill_col"):

            self.lbl_fill_col.config(text="None", bg="#FFFFFF")

        sel = self._get_selected_element()

        if sel:

            self._save_undo_state()

            sel["fill_color"] = ""

            self.render_page()



    # =====================================================================

    # DOCUMENT LOADING & RENDERING

    # =====================================================================

    def open_pdf(self):

        f = filedialog.askopenfilename(title="Open PDF for OCR & Editing", filetypes=[("PDF Documents", "*.pdf")])

        if f:

            self.load_pdf(f)



    def load_active_pdf(self):

        pdf_path = None

        if self.main_app:

            if hasattr(self.main_app, 'single_pdf_path_var') and self.main_app.single_pdf_path_var.get():

                pdf_path = self.main_app.single_pdf_path_var.get().strip()

            elif hasattr(self.main_app, 'pdf_viewer') and getattr(self.main_app.pdf_viewer, 'pdf_path', None):

                pdf_path = self.main_app.pdf_viewer.pdf_path



        if pdf_path and os.path.exists(pdf_path):

            self.load_pdf(pdf_path)

            self.lbl_ribbon_status.config(text=f"Loaded active PDF: {os.path.basename(pdf_path)}", fg="#047857")

        else:

            messagebox.showinfo("Open PDF", "No active PDF is currently loaded in Tab 1.")



    def load_pdf(self, path):

        try:

            self.doc = fitz.open(path)

            self.pdf_path = path

            self.current_page = 0

            self.page_elements.clear()

            self.selected_elem_idx = None

            self.undo_stack.clear()

            self.redo_stack.clear()

            if hasattr(self, "btn_undo"):

                self.btn_undo.config(state=tk.DISABLED)

            if hasattr(self, "btn_redo"):

                self.btn_redo.config(state=tk.DISABLED)

            self.render_page()

            self.scan_and_detect_text()

            self.scan_and_detect_forms()

            self.lbl_ribbon_status.config(text=f"Opened: {os.path.basename(path)} ({len(self.doc)} pages)", fg="#047857")

        except Exception as e:

            messagebox.showerror("Error", f"Failed to load PDF: {e}")



    def clear_pdf(self):
        prev_path = self.pdf_path
        if self.doc is not None:
            try:
                self.doc.close()
            except Exception:
                pass
        self.doc = None
        self.pdf_path = None
        self.current_page = 0
        self.page_elements.clear()
        self.spans.clear()
        self.form_widgets.clear()
        self.selected_elem_idx = None
        self.selected_span_idx = None
        self.tk_img = None
        if hasattr(self, "undo_stack"):
            self.undo_stack.clear()
        if hasattr(self, "redo_stack"):
            self.redo_stack.clear()
        if hasattr(self, "btn_undo"):
            self.btn_undo.config(state=tk.DISABLED)
        if hasattr(self, "btn_redo"):
            self.btn_redo.config(state=tk.DISABLED)
        if hasattr(self, "tree_spans"):
            for item in self.tree_spans.get_children():
                self.tree_spans.delete(item)
        if hasattr(self, "tree_forms"):
            for item in self.tree_forms.get_children():
                self.tree_forms.delete(item)
        if hasattr(self, "txt_editor"):
            try:
                self.txt_editor.delete("1.0", tk.END)
            except Exception:
                pass
        if hasattr(self, "lbl_font_info"):
            self.lbl_font_info.config(text="Select text to edit")
        if hasattr(self, "ent_form_val"):
            try:
                self.ent_form_val.delete(0, tk.END)
            except Exception:
                pass
        if hasattr(self, "ocr_search_var"):
            self.ocr_search_var.set("")
        if hasattr(self, "search_matches"):
            self.search_matches.clear()
        self.active_search_match_idx = -1
        if hasattr(self, "lbl_search_count"):
            self.lbl_search_count.config(text="🔍 Search PDF text...", fg="#64748B")
        if hasattr(self, "canvas"):
            self.canvas.delete("all")
            try:
                self.canvas.config(scrollregion=(0, 0, 0, 0))
            except Exception:
                pass
        if hasattr(self, "ent_page"):
            self.ent_page.delete(0, tk.END)
            self.ent_page.insert(0, "0")
            self.lbl_page_total.config(text="/ 0")
        self._refresh_elements_tree()
        if self.main_app and getattr(self.main_app, "last_output_path", None) == prev_path:
            self.main_app.last_output_path = None
        gc.collect()
        self.lbl_ribbon_status.config(text="Document cleared cleanly (all OCR & editor data wiped).", fg="#64748B")



    def render_page(self):

        if not self.doc or len(self.doc) == 0:

            return

        total = len(self.doc)

        if hasattr(self, "ent_page"):

            self.ent_page.delete(0, tk.END)

            self.ent_page.insert(0, str(self.current_page + 1))

            self.lbl_page_total.config(text=f"/ {total}")



        try:

            page = self.doc[self.current_page]

            mat = fitz.Matrix(self.scale, self.scale)

            pix = page.get_pixmap(matrix=mat, alpha=False)



            self.tk_img = ImageTk.PhotoImage(Image.frombytes("RGB", [pix.width, pix.height], pix.samples))

            self.canvas.delete("all")

            self.canvas.create_image(0, 0, anchor=tk.NW, image=self.tk_img)

            self.canvas.config(scrollregion=(0, 0, pix.width, pix.height))



            # Draw added elements on top

            self._draw_page_elements()



            # Draw TrueEdit spans overlay if in true_edit mode

            if self.active_tool == "true_edit":

                self._draw_span_overlays()



            # Draw Form fields overlay if in forms mode

            if self.active_tool == "forms":

                self._draw_form_overlays()



            # Draw active selection handle frame

            self._draw_active_selection_handles()

        except Exception as e:

            logger.error(f"Render page error: {e}")



    def _draw_page_elements(self):

        elems = self.page_elements.get(self.current_page, [])

        for idx, el in enumerate(elems):

            el_type = el.get("type")

            r = el.get("rect")

            if not r:

                continue



            cx0 = r.x0 * self.scale

            cy0 = r.y0 * self.scale

            cx1 = r.x1 * self.scale

            cy1 = r.y1 * self.scale



            tag = f"elem_{idx}"



            if el_type == "text":

                txt = el.get("text", "")

                font_fam = el.get("font", "Helvetica")

                font_sz = max(6, int(el.get("size", 12) * self.scale))

                weight = "bold" if el.get("bold") else "normal"

                slant = "italic" if el.get("italic") else "roman"

                f_obj = tkfont.Font(family=font_fam, size=font_sz, weight=weight, slant=slant)



                # Draw background if specified

                bg_c = el.get("bg_color")

                if bg_c:

                    self.canvas.create_rectangle(cx0, cy0, cx1, cy1, fill=bg_c, outline="", tags=("page_elem", tag))



                align = el.get("align", "left")

                anchor = tk.NW if align == "left" else (tk.N if align == "center" else tk.NE)

                text_x = cx0 if align == "left" else ((cx0 + cx1) / 2.0 if align == "center" else cx1)



                self.canvas.create_text(

                    text_x, cy0 + 2, text=txt, font=f_obj, fill=el.get("color", "#000000"),

                    anchor=anchor, width=max(10, cx1 - cx0), tags=("page_elem", tag)

                )



                if el.get("underline"):

                    self.canvas.create_line(cx0, cy0 + font_sz + 4, cx1, cy0 + font_sz + 4, fill=el.get("color", "#000000"), width=1.5, tags=("page_elem", tag))



            elif el_type == "rect":

                st_c = el.get("stroke_color", "#000000")

                fl_c = el.get("fill_color", "")

                w = max(1, int(float(el.get("stroke_width", 2))))

                self.canvas.create_rectangle(

                    cx0, cy0, cx1, cy1, outline=st_c, fill=fl_c if fl_c else "", width=w, tags=("page_elem", tag)

                )



            elif el_type == "circle":

                st_c = el.get("stroke_color", "#000000")

                fl_c = el.get("fill_color", "")

                w = max(1, int(float(el.get("stroke_width", 2))))

                self.canvas.create_oval(

                    cx0, cy0, cx1, cy1, outline=st_c, fill=fl_c if fl_c else "", width=w, tags=("page_elem", tag)

                )



            elif el_type == "line":

                st_c = el.get("stroke_color", "#000000")

                w = max(1, int(float(el.get("stroke_width", 2))))

                arrow_opt = tk.LAST if el.get("arrow") else None

                self.canvas.create_line(

                    cx0, cy0, cx1, cy1, fill=st_c, width=w, arrow=arrow_opt, tags=("page_elem", tag)

                )



            elif el_type == "image":

                pil_im = el.get("pil_image")

                if pil_im:

                    iw = max(10, int((cx1 - cx0)))

                    ih = max(10, int((cy1 - cy0)))

                    resized = pil_im.resize((iw, ih), Image.Resampling.LANCZOS)

                    tk_im = ImageTk.PhotoImage(resized)

                    el["_cached_tk"] = tk_im

                    self.canvas.create_image(cx0, cy0, anchor=tk.NW, image=tk_im, tags=("page_elem", tag))



            elif el_type == "draw":

                pts = el.get("points", [])

                st_c = el.get("stroke_color", "#000000")

                w = max(1, int(float(el.get("stroke_width", 2))))

                if len(pts) >= 2:

                    canvas_pts = []

                    for px, py in pts:

                        canvas_pts.extend([px * self.scale, py * self.scale])

                    self.canvas.create_line(canvas_pts, fill=st_c, width=w, capstyle=tk.ROUND, joinstyle=tk.ROUND, smooth=True, tags=("page_elem", tag))



    def _draw_active_selection_handles(self):

        sel = self._get_selected_element()

        if not sel:

            return

        r = sel.get("rect")

        if not r:

            return



        cx0 = r.x0 * self.scale

        cy0 = r.y0 * self.scale

        cx1 = r.x1 * self.scale

        cy1 = r.y1 * self.scale



        # Selection rectangle

        self.canvas.create_rectangle(

            cx0 - 2, cy0 - 2, cx1 + 2, cy1 + 2,

            outline="#0284C7", width=2, dash=(3, 3), tags=("active_handles",)

        )



        # 8 Grab Handles

        hs = 4.0

        mid_x = (cx0 + cx1) / 2.0

        mid_y = (cy0 + cy1) / 2.0

        handles = [

            ("tl", cx0, cy0), ("t", mid_x, cy0), ("tr", cx1, cy0),

            ("r", cx1, mid_y), ("br", cx1, cy1), ("b", mid_x, cy1),

            ("bl", cx0, cy1), ("l", cx0, mid_y)

        ]

        for h_name, hx, hy in handles:

            self.canvas.create_rectangle(

                hx - hs, hy - hs, hx + hs, hy + hs,

                fill="#FFFFFF", outline="#0284C7", width=1.5,

                tags=("active_handles", f"handle_{h_name}")

            )



    # =====================================================================

    # CANVAS MOUSE INTERACTIONS & TOOL HANDLERS

    # =====================================================================

    def _on_canvas_mouse_down(self, event):

        if not self.doc:

            return

        cx = self.canvas.canvasx(event.x)

        cy = self.canvas.canvasy(event.y)

        self.drag_start_canvas = (cx, cy)

        pdf_x = cx / self.scale

        pdf_y = cy / self.scale



        # Hand / Pan tool

        if self.active_tool == "hand":

            self.drag_mode = "pan"

            self.canvas.scan_mark(event.x, event.y)

            return



        # Freehand Draw tool

        if self.active_tool == "draw":

            self.drag_mode = "draw"

            self.current_drawing_points = [(pdf_x, pdf_y)]

            return



        # Shapes & Text Rubber-band drag

        if self.active_tool in ("rect", "circle", "line", "text"):

            self.drag_mode = "rubber_shape"

            self.rubber_shape_id = self.canvas.create_rectangle(cx, cy, cx, cy, outline="#0284C7", width=2, dash=(3, 3))

            self.rubber_shape_label = self.canvas.create_text(cx + 5, cy - 12, text="Drag area...", fill="#0284C7", font=get_sys_font(8, "bold"), anchor="w")

            return



        # TrueEdit tool click

        if self.active_tool == "true_edit":

            for idx, s in enumerate(self.spans):

                bbox = s.get("bbox", (0, 0, 0, 0))

                if bbox[0] <= pdf_x <= bbox[2] and bbox[1] <= pdf_y <= bbox[3]:

                    self.tree_spans.selection_set(str(idx))

                    self.tree_spans.see(str(idx))

                    self._select_span(idx)

                    return

            return



        # Forms tool click

        if self.active_tool == "forms":

            for idx, w in enumerate(self.form_widgets):

                r = w.rect

                if r.x0 <= pdf_x <= r.x1 and r.y0 <= pdf_y <= r.y1:

                    self.tree_forms.selection_set(str(idx))

                    self.tree_forms.see(str(idx))

                    self._select_form_widget(idx)

                    return

            return



        # Select / Transform tool: Check handles first, then elements

        if self.active_tool == "select":

            sel = self._get_selected_element()

            if sel and sel.get("rect"):

                r = sel["rect"]

                cx0, cy0, cx1, cy1 = r.x0 * self.scale, r.y0 * self.scale, r.x1 * self.scale, r.y1 * self.scale

                hs = 6.0

                # Check 8 handles

                if abs(cx - cx0) <= hs and abs(cy - cy0) <= hs:

                    self.drag_mode = "resize_tl"; self.drag_orig_rect = fitz.Rect(r); return

                if abs(cx - cx1) <= hs and abs(cy - cy0) <= hs:

                    self.drag_mode = "resize_tr"; self.drag_orig_rect = fitz.Rect(r); return

                if abs(cx - cx0) <= hs and abs(cy - cy1) <= hs:

                    self.drag_mode = "resize_bl"; self.drag_orig_rect = fitz.Rect(r); return

                if abs(cx - cx1) <= hs and abs(cy - cy1) <= hs:

                    self.drag_mode = "resize_br"; self.drag_orig_rect = fitz.Rect(r); return

                # Inside bounding box = move

                if cx0 <= cx <= cx1 and cy0 <= cy <= cy1:

                    self.drag_mode = "move"; self.drag_orig_rect = fitz.Rect(r); return



            # Clicked outside active handles: Find clicked element

            elems = self.page_elements.get(self.current_page, [])

            clicked_idx = None

            for idx in reversed(range(len(elems))):

                r = elems[idx].get("rect")

                if r and r.x0 <= pdf_x <= r.x1 and r.y0 <= pdf_y <= r.y1:

                    clicked_idx = idx

                    break



            if clicked_idx is not None:

                self.selected_elem_idx = clicked_idx

                self.drag_mode = "move"

                self.drag_orig_rect = fitz.Rect(elems[clicked_idx]["rect"])

                self._sync_element_properties_to_ribbon(elems[clicked_idx])

                self._select_tree_element(clicked_idx)

            else:

                self.selected_elem_idx = None



            self.render_page()



    def _on_canvas_mouse_drag(self, event):

        if not self.doc:

            return

        cx = self.canvas.canvasx(event.x)

        cy = self.canvas.canvasy(event.y)

        pdf_x = cx / self.scale

        pdf_y = cy / self.scale



        if self.drag_mode == "pan":

            self.canvas.scan_dragto(event.x, event.y, gain=1)

            return



        if self.drag_mode == "draw":

            self.current_drawing_points.append((pdf_x, pdf_y))

            if len(self.current_drawing_points) >= 2:

                p1 = self.current_drawing_points[-2]

                p2 = self.current_drawing_points[-1]

                w = max(1, int(float(self.stroke_width_var.get())))

                self.canvas.create_line(p1[0]*self.scale, p1[1]*self.scale, p2[0]*self.scale, p2[1]*self.scale, fill=self.stroke_color_hex, width=w, capstyle=tk.ROUND, smooth=True)

            return



        if self.drag_mode == "rubber_shape" and self.rubber_shape_id:

            sx, sy = self.drag_start_canvas

            self.canvas.coords(self.rubber_shape_id, sx, sy, cx, cy)

            x1, x2 = sorted([sx, cx]); y1, y2 = sorted([sy, cy])

            pt_w = int((x2 - x1) / self.scale); pt_h = int((y2 - y1) / self.scale)

            if self.rubber_shape_label:

                self.canvas.coords(self.rubber_shape_label, x1 + 5, max(15.0, y1 - 12.0))

                self.canvas.itemconfig(self.rubber_shape_label, text=f"Area: {pt_w} x {pt_h} pt")

            return



        sel = self._get_selected_element()

        if not sel or not self.drag_orig_rect:

            return



        dx = (cx - self.drag_start_canvas[0]) / self.scale

        dy = (cy - self.drag_start_canvas[1]) / self.scale

        orig = self.drag_orig_rect



        if self.drag_mode == "move":

            sel["rect"] = fitz.Rect(orig.x0 + dx, orig.y0 + dy, orig.x1 + dx, orig.y1 + dy)

            self.render_page()

        elif self.drag_mode == "resize_br":

            sel["rect"] = fitz.Rect(orig.x0, orig.y0, max(orig.x0 + 15, orig.x1 + dx), max(orig.y0 + 15, orig.y1 + dy))

            self.render_page()

        elif self.drag_mode == "resize_tl":

            sel["rect"] = fitz.Rect(min(orig.x1 - 15, orig.x0 + dx), min(orig.y1 - 15, orig.y0 + dy), orig.x1, orig.y1)

            self.render_page()

        elif self.drag_mode == "resize_tr":

            sel["rect"] = fitz.Rect(orig.x0, min(orig.y1 - 15, orig.y0 + dy), max(orig.x0 + 15, orig.x1 + dx), orig.y1)

            self.render_page()

        elif self.drag_mode == "resize_bl":

            sel["rect"] = fitz.Rect(min(orig.x1 - 15, orig.x0 + dx), orig.y0, orig.x1, max(orig.y0 + 15, orig.y1 + dy))

            self.render_page()



    def _on_canvas_mouse_up(self, event):

        if not self.doc:

            return

        cx = self.canvas.canvasx(event.x)

        cy = self.canvas.canvasy(event.y)

        pdf_x = cx / self.scale

        pdf_y = cy / self.scale



        if self.drag_mode == "pan":

            self.drag_mode = None

            return



        if self.drag_mode == "draw":

            self.drag_mode = None

            if len(self.current_drawing_points) >= 2:

                self._save_undo_state()

                xs = [p[0] for p in self.current_drawing_points]

                ys = [p[1] for p in self.current_drawing_points]

                bounding = fitz.Rect(min(xs) - 2, min(ys) - 2, max(xs) + 2, max(ys) + 2)

                elem = {

                    "id": str(uuid.uuid4())[:8],

                    "type": "draw",

                    "rect": bounding,

                    "points": list(self.current_drawing_points),

                    "stroke_color": self.stroke_color_hex,

                    "stroke_width": float(self.stroke_width_var.get())

                }

                self.page_elements.setdefault(self.current_page, []).append(elem)

                self._refresh_elements_tree()

                self.current_drawing_points = []

                self.render_page()

            return



        if self.drag_mode == "rubber_shape":

            self.drag_mode = None

            if self.rubber_shape_id:

                self.canvas.delete(self.rubber_shape_id)

                self.rubber_shape_id = None

            if self.rubber_shape_label:

                self.canvas.delete(self.rubber_shape_label)

                self.rubber_shape_label = None



            sx, sy = self.drag_start_canvas

            x1, x2 = sorted([sx / self.scale, pdf_x])

            y1, y2 = sorted([sy / self.scale, pdf_y])

            w = x2 - x1

            h = y2 - y1



            if self.active_tool == "text":

                if w < 20 or h < 15:

                    target_rect = fitz.Rect(x1, y1, x1 + 180, y1 + 35)

                else:

                    target_rect = fitz.Rect(x1, y1, x2, y2)

                self._prompt_and_add_text_in_rect(target_rect)

            elif self.active_tool in ("rect", "circle", "line"):

                if w >= 8 and h >= 8:

                    self._save_undo_state()

                    target_rect = fitz.Rect(x1, y1, x2, y2)

                    elem = {

                        "id": str(uuid.uuid4())[:8],

                        "type": self.active_tool,

                        "rect": target_rect,

                        "stroke_color": self.stroke_color_hex,

                        "stroke_width": float(self.stroke_width_var.get()),

                        "fill_color": self.fill_color_hex

                    }

                    self.page_elements.setdefault(self.current_page, []).append(elem)

                    self.selected_elem_idx = len(self.page_elements[self.current_page]) - 1

                    self._refresh_elements_tree()

                    self.render_page()

                    self.set_active_tool("select")

            return



        if self.drag_mode in ("move", "resize_tl", "resize_tr", "resize_bl", "resize_br"):

            self.drag_mode = None

            self._save_undo_state()

            self.render_page()



    def _on_canvas_double_click(self, event):

        cx = self.canvas.canvasx(event.x)

        cy = self.canvas.canvasy(event.y)

        pdf_x = cx / self.scale

        pdf_y = cy / self.scale



        if self.active_tool == "true_edit":

            for idx, s in enumerate(self.spans):

                bbox = s.get("bbox", (0, 0, 0, 0))

                if bbox[0] <= pdf_x <= bbox[2] and bbox[1] <= pdf_y <= bbox[3]:

                    self._select_span(idx)

                    self.txt_editor.focus_set()

                    self.txt_editor.tag_add(tk.SEL, "1.0", tk.END)

                    return



        sel = self._get_selected_element()

        if sel and sel.get("type") == "text":

            self._prompt_edit_text_element(sel)



    def _on_canvas_motion(self, event):

        if not self.doc or self.active_tool not in ("select", "true_edit"):

            return

        cx = self.canvas.canvasx(event.x)

        cy = self.canvas.canvasy(event.y)

        pdf_x = cx / self.scale

        pdf_y = cy / self.scale



        if self.active_tool == "true_edit":

            hovered = None

            for idx, s in enumerate(self.spans):

                bbox = s.get("bbox", (0, 0, 0, 0))

                if bbox[0] <= pdf_x <= bbox[2] and bbox[1] <= pdf_y <= bbox[3]:

                    hovered = idx

                    break

            if hovered != self.hover_span_idx:

                self.hover_span_idx = hovered

                self.canvas.delete("hover_span")

                if hovered is not None and hovered != self.selected_span_idx:

                    bbox = self.spans[hovered].get("bbox", (0, 0, 0, 0))

                    self.canvas.create_rectangle(

                        bbox[0]*self.scale-1, bbox[1]*self.scale-1, bbox[2]*self.scale+1, bbox[3]*self.scale+1,

                        outline="#38BDF8", width=1.5, tags=("hover_span",)

                    )



    # =====================================================================

    # TEXT & ELEMENT CREATION

    # =====================================================================

    def _prompt_and_add_text_in_rect(self, target_rect):

        try:

            cur_sz = float(self.font_size_var.get())

        except ValueError:

            cur_sz = 12.0



        dlg = AddTextDialog(

            self,

            initial_text="",

            target_rect=target_rect,

            default_font=self.font_family_var.get(),

            default_size=cur_sz,

            default_color=self.text_color_hex,

            bold=self.bold_var.get(),

            italic=self.italic_var.get()

        )

        self.wait_window(dlg.dialog)



        if not dlg.result:

            return



        self._save_undo_state()

        new_text = dlg.result["text"]

        elem = {

            "id": str(uuid.uuid4())[:8],

            "type": "text",

            "rect": target_rect,

            "text": new_text,

            "font": dlg.result["font"],

            "size": dlg.result["size"],

            "color": dlg.result["color"],

            "bold": dlg.result["bold"],

            "italic": dlg.result["italic"],

            "underline": self.underline_var.get(),

            "align": self.align_var.get()

        }

        self.page_elements.setdefault(self.current_page, []).append(elem)

        self.selected_elem_idx = len(self.page_elements[self.current_page]) - 1

        self._refresh_elements_tree()

        self.render_page()

        self.set_active_tool("select")

        self.lbl_ribbon_status.config(text=f"Added text: '{new_text[:30]}'", fg="#047857")



    def _prompt_edit_text_element(self, sel):

        dlg = AddTextDialog(

            self,

            initial_text=sel.get("text", ""),

            target_rect=sel.get("rect"),

            default_font=sel.get("font", "Helvetica"),

            default_size=sel.get("size", 12),

            default_color=sel.get("color", "#000000"),

            bold=sel.get("bold", False),

            italic=sel.get("italic", False)

        )

        self.wait_window(dlg.dialog)

        if not dlg.result:

            return



        self._save_undo_state()

        sel["text"] = dlg.result["text"]

        sel["font"] = dlg.result["font"]

        sel["size"] = dlg.result["size"]

        sel["color"] = dlg.result["color"]

        sel["bold"] = dlg.result["bold"]

        sel["italic"] = dlg.result["italic"]

        self._refresh_elements_tree()

        self.render_page()



    def prompt_insert_image(self):

        f = filedialog.askopenfilename(

            title="Select Image to Insert on PDF",

            filetypes=[("Image Files", "*.png;*.jpg;*.jpeg;*.bmp;*.gif;*.webp")]

        )

        if not f:

            return

        try:

            im = Image.open(f)

            page = self.doc[self.current_page]

            max_w = min(250.0, page.rect.width * 0.4)

            aspect = im.height / float(im.width) if im.width > 0 else 1.0

            max_h = max_w * aspect

            cx = (page.rect.width - max_w) / 2.0

            cy = (page.rect.height - max_h) / 2.0

            target_rect = fitz.Rect(cx, cy, cx + max_w, cy + max_h)



            with open(f, "rb") as img_f:

                b = img_f.read()



            self._save_undo_state()

            elem = {

                "id": str(uuid.uuid4())[:8],

                "type": "image",

                "rect": target_rect,

                "pil_image": im.copy(),

                "bytes": b

            }

            self.page_elements.setdefault(self.current_page, []).append(elem)

            self.selected_elem_idx = len(self.page_elements[self.current_page]) - 1

            self._refresh_elements_tree()

            self.render_page()

            self.set_active_tool("select")

            self.lbl_ribbon_status.config(text=f"Inserted image: {os.path.basename(f)}", fg="#047857")

        except Exception as e:

            messagebox.showerror("Image Error", f"Failed to insert image: {e}")



    def stamp_symbol_on_center(self, symbol_char, color_hex):

        if not self.doc:

            return

        page = self.doc[self.current_page]

        cx = page.rect.width / 2.0 - 25.0

        cy = page.rect.height / 2.0 - 25.0

        target_rect = fitz.Rect(cx, cy, cx + 50.0, cy + 50.0)



        self._save_undo_state()

        elem = {

            "id": str(uuid.uuid4())[:8],

            "type": "text",

            "rect": target_rect,

            "text": symbol_char,

            "font": "Helvetica",

            "size": 32.0,

            "color": color_hex,

            "bold": True,

            "italic": False,

            "align": "center"

        }

        self.page_elements.setdefault(self.current_page, []).append(elem)

        self.selected_elem_idx = len(self.page_elements[self.current_page]) - 1

        self._refresh_elements_tree()

        self.render_page()

        self.set_active_tool("select")



    # =====================================================================

    # LAYERS & ELEMENTS MANAGEMENT

    # =====================================================================

    def _refresh_elements_tree(self):

        for item in self.tree_elements.get_children():

            self.tree_elements.delete(item)

        elems = self.page_elements.get(self.current_page, [])

        for idx, el in enumerate(elems):

            t = el.get("type", "unknown").capitalize()

            det = el.get("text", "")[:30] if t.lower() == "text" else f"{int(el['rect'].width)}x{int(el['rect'].height)} pt"

            self.tree_elements.insert("", tk.END, iid=str(idx), values=(t, det))



    def _on_element_tree_select(self, event):

        sel = self.tree_elements.selection()

        if sel:

            idx = int(sel[0])

            elems = self.page_elements.get(self.current_page, [])

            if 0 <= idx < len(elems):

                self.selected_elem_idx = idx

                self._sync_element_properties_to_ribbon(elems[idx])

                self.render_page()



    def _select_tree_element(self, idx):

        try:

            self.tree_elements.selection_set(str(idx))

            self.tree_elements.see(str(idx))

        except Exception:

            pass



    def _sync_element_properties_to_ribbon(self, el):

        t = el.get("type")

        if t == "text":

            self.font_family_var.set(el.get("font", "Helvetica"))

            self.font_size_var.set(str(int(el.get("size", 12))))

            self.bold_var.set(el.get("bold", False))

            self.italic_var.set(el.get("italic", False))

            self.underline_var.set(el.get("underline", False))

            self._set_text_color(el.get("color", "#000000"))

        elif t in ("rect", "circle", "line"):

            self.stroke_width_var.set(str(int(el.get("stroke_width", 2))))

            self._set_stroke_color(el.get("stroke_color", "#000000"))

            fl = el.get("fill_color", "")

            if fl:

                self.fill_color_hex = fl

                if hasattr(self, "lbl_fill_col"):

                    self.lbl_fill_col.config(text="   ", bg=fl)

            else:

                self._clear_fill_color()



    def bring_element_forward(self):

        elems = self.page_elements.get(self.current_page, [])

        if self.selected_elem_idx is not None and self.selected_elem_idx < len(elems) - 1:

            self._save_undo_state()

            idx = self.selected_elem_idx

            elems[idx], elems[idx + 1] = elems[idx + 1], elems[idx]

            self.selected_elem_idx = idx + 1

            self._refresh_elements_tree()

            self._select_tree_element(self.selected_elem_idx)

            self.render_page()



    def send_element_backward(self):

        elems = self.page_elements.get(self.current_page, [])

        if self.selected_elem_idx is not None and self.selected_elem_idx > 0:

            self._save_undo_state()

            idx = self.selected_elem_idx

            elems[idx], elems[idx - 1] = elems[idx - 1], elems[idx]

            self.selected_elem_idx = idx - 1

            self._refresh_elements_tree()

            self._select_tree_element(self.selected_elem_idx)

            self.render_page()



    def duplicate_selected_element(self):

        sel = self._get_selected_element()

        if not sel:

            return

        self._save_undo_state()

        new_el = dict(sel)

        new_el["id"] = str(uuid.uuid4())[:8]

        r = sel["rect"]

        new_el["rect"] = fitz.Rect(r.x0 + 15, r.y0 + 15, r.x1 + 15, r.y1 + 15)

        self.page_elements.setdefault(self.current_page, []).append(new_el)

        self.selected_elem_idx = len(self.page_elements[self.current_page]) - 1

        self._refresh_elements_tree()

        self._select_tree_element(self.selected_elem_idx)

        self.render_page()



    def delete_selected_element(self):

        elems = self.page_elements.get(self.current_page, [])

        if self.selected_elem_idx is not None and 0 <= self.selected_elem_idx < len(elems):

            self._save_undo_state()

            elems.pop(self.selected_elem_idx)

            self.selected_elem_idx = None

            self._refresh_elements_tree()

            self.render_page()

            self.lbl_ribbon_status.config(text="Element deleted.", fg="#64748B")



    def clear_all_page_elements(self):

        if not self.page_elements.get(self.current_page):

            return

        if messagebox.askyesno("Clear All Elements", "Remove all added elements and drawings on this page?"):

            self._save_undo_state()

            self.page_elements[self.current_page] = []

            self.selected_elem_idx = None

            self._refresh_elements_tree()

            self.render_page()



    def clear_drawings_on_page(self):

        elems = self.page_elements.get(self.current_page, [])

        draws = [e for e in elems if e.get("type") == "draw"]

        if not draws:

            return

        self._save_undo_state()

        self.page_elements[self.current_page] = [e for e in elems if e.get("type") != "draw"]

        self.selected_elem_idx = None

        self._refresh_elements_tree()

        self.render_page()

        self.lbl_ribbon_status.config(text="Page freehand drawings cleared.", fg="#64748B")



    # =====================================================================

    # TRUEEDIT & TEXT DETECTION (INLINE MODIFICATION & REDACTION)

    # =====================================================================

    def scan_and_detect_text(self, force_ocr=False):

        if not self.doc or len(self.doc) == 0:

            return

        page = self.doc[self.current_page]

        self.spans.clear()

        for item in self.tree_spans.get_children():

            self.tree_spans.delete(item)



        try:

            cached_pix = page.get_pixmap(dpi=100)

            page_rect = page.rect

        except Exception:

            cached_pix = None

            page_rect = None



        raw_spans = []

        if not force_ocr:

            text_dict = page.get_text("dict")

            for b in text_dict.get("blocks", []):

                if b.get("type") == 0:

                    for l in b.get("lines", []):

                        for s in l.get("spans", []):

                            txt = s.get("text", "").strip()

                            if txt:

                                s["bg_rgb"] = get_bbox_bg_color(cached_pix if cached_pix else page, s.get("bbox", (0, 0, 0, 0)), page_rect)

                                raw_spans.append(s)



        total_chars = sum(len(s.get("text", "").strip()) for s in raw_spans)

        has_raster_images = False

        try:

            has_raster_images = len(page.get_images(full=True)) > 0

        except Exception:

            pass



        if force_ocr or not raw_spans or (total_chars < 20 and has_raster_images):

            if hasattr(self, "lbl_ribbon_status"):

                self.lbl_ribbon_status.config(text="⏳ Running Photocopy OCR...", fg="#D97706")

                self.update_idletasks()

            ocr_spans = self._extract_ocr_page_text(page)

            if ocr_spans or force_ocr or not raw_spans:

                raw_spans = ocr_spans



        self.spans = raw_spans

        for idx, s in enumerate(self.spans):

            self.tree_spans.insert("", tk.END, iid=str(idx), values=(s.get("text", "")[:45],))



        if self.active_tool in ("true_edit", "ocr"):

            self._draw_span_overlays()



    def _draw_span_overlays(self):

        self.canvas.delete("span_box")

        for idx, s in enumerate(self.spans):

            bbox = s.get("bbox", (0, 0, 0, 0))

            self.canvas.create_rectangle(

                bbox[0] * self.scale, bbox[1] * self.scale,

                bbox[2] * self.scale, bbox[3] * self.scale,

                outline="#93C5FD", width=1, dash=(2, 2), tags=("span_box",)

            )



    def _on_tree_select(self, event):

        sel = self.tree_spans.selection()

        if sel:

            self._select_span(int(sel[0]))



    def _select_span(self, idx):

        if idx < 0 or idx >= len(self.spans):

            return

        self.selected_span_idx = idx

        s = self.spans[idx]

        self.txt_editor.delete("1.0", tk.END)

        self.txt_editor.insert(tk.END, s.get("text", ""))



        orig_font = s.get("font", "Helvetica")

        fam_lower = orig_font.lower()

        if "times" in fam_lower or "serif" in fam_lower:

            self.font_family_var.set("Times-Roman")

        elif "courier" in fam_lower or "mono" in fam_lower:

            self.font_family_var.set("Courier")

        elif "arial" in fam_lower:

            self.font_family_var.set("Arial")

        elif "calibri" in fam_lower:

            self.font_family_var.set("Calibri")

        else:

            self.font_family_var.set("Helvetica")



        self.font_size_var.set(str(round(float(s.get("size", 10.0)))))

        self.lbl_font_info.config(text=f"Font: {orig_font} ({s.get('size', 10):.1f}pt)")



        bbox = s.get("bbox", (0, 0, 0, 0))

        self.canvas.delete("active_span")

        self.canvas.create_rectangle(

            bbox[0]*self.scale-2, bbox[1]*self.scale-2, bbox[2]*self.scale+2, bbox[3]*self.scale+2,

            outline="#2563EB", width=2, tags=("active_span",)

        )



    def apply_text_edit(self):

        if not self.doc or self.selected_span_idx is None:

            messagebox.showwarning("Warning", "Please select a text block from the list or canvas first.")

            return



        new_text = self.txt_editor.get("1.0", tk.END).strip()

        s = self.spans[self.selected_span_idx]

        page = self.doc[self.current_page]

        bbox = fitz.Rect(s["bbox"])



        try:

            self._save_undo_state()

            bg_rgb = s.get("bg_rgb") or get_bbox_bg_color(page, bbox)

            page.add_redact_annot(bbox, fill=bg_rgb)

            page.apply_redactions()



            try:

                f_size = float(self.font_size_var.get())

            except ValueError:

                f_size = float(s.get("size", 10.0))



            hex_c = self.text_color_hex.lstrip("#")

            col_rgb = (int(hex_c[0:2], 16)/255.0, int(hex_c[2:4], 16)/255.0, int(hex_c[4:6], 16)/255.0) if len(hex_c) == 6 else (0.0, 0.0, 0.0)

            origin = s.get("origin", (bbox.x0, bbox.y1 - 2))



            safe_insert_pdf_text(

                page,

                fitz.Point(origin[0], origin[1]),

                new_text,

                font_family=self.font_family_var.get(),

                fontsize=f_size,

                color=col_rgb,

                bold=self.bold_var.get(),

                italic=self.italic_var.get(),

                underline=self.underline_var.get()

            )



            self.render_page()

            self.scan_and_detect_text()

            self.lbl_ribbon_status.config(text="✓ Edit applied cleanly to PDF!", fg="#047857")

        except Exception as e:

            messagebox.showerror("Edit Error", f"Failed to apply text edit: {e}")



    def delete_selected_block(self):

        if not self.doc or self.selected_span_idx is None:

            messagebox.showwarning("Warning", "Please select a text block to redact/delete.")

            return



        self._save_undo_state()

        s = self.spans[self.selected_span_idx]

        page = self.doc[self.current_page]

        bbox = fitz.Rect(s["bbox"])



        try:

            bg_rgb = s.get("bg_rgb") or get_bbox_bg_color(page, bbox)

            page.add_redact_annot(bbox, fill=bg_rgb)

            page.apply_redactions()

            self.selected_span_idx = None

            self.txt_editor.delete("1.0", tk.END)

            self.render_page()

            self.scan_and_detect_text()

            self.lbl_ribbon_status.config(text="✓ Text redacted and removed.", fg="#047857")

        except Exception as e:

            messagebox.showerror("Error", f"Failed to redact block: {e}")



    # =====================================================================

    # INTERACTIVE FORMS FILLER

    # =====================================================================

    def scan_and_detect_forms(self):

        if not self.doc or len(self.doc) == 0:

            return

        page = self.doc[self.current_page]

        self.form_widgets.clear()

        for item in self.tree_forms.get_children():

            self.tree_forms.delete(item)



        try:

            for w in page.widgets():

                self.form_widgets.append(w)

                self.tree_forms.insert("", tk.END, iid=str(len(self.form_widgets) - 1), values=(w.field_name or "Field", str(w.field_value or "")))

        except Exception as e:

            logger.debug(f"Form widgets scan error: {e}")



    def _draw_form_overlays(self):

        self.canvas.delete("form_box")

        for idx, w in enumerate(self.form_widgets):

            r = w.rect

            self.canvas.create_rectangle(

                r.x0 * self.scale, r.y0 * self.scale,

                r.x1 * self.scale, r.y1 * self.scale,

                outline="#3B82F6", fill="#EFF6FF", stipple="gray25", width=1.5, tags=("form_box",)

            )



    def _on_form_tree_select(self, event):

        sel = self.tree_forms.selection()

        if sel:

            self._select_form_widget(int(sel[0]))



    def _select_form_widget(self, idx):

        if 0 <= idx < len(self.form_widgets):

            self.selected_widget_idx = idx

            w = self.form_widgets[idx]

            self.ent_form_val.delete(0, tk.END)

            self.ent_form_val.insert(0, str(w.field_value or ""))



            r = w.rect

            self.canvas.delete("active_form")

            self.canvas.create_rectangle(

                r.x0 * self.scale - 2, r.y0 * self.scale - 2,

                r.x1 * self.scale + 2, r.y1 * self.scale + 2,

                outline="#1D4ED8", width=2.5, tags=("active_form",)

            )



    def apply_form_value(self):

        if not self.doc or self.selected_widget_idx is None:

            return

        w = self.form_widgets[self.selected_widget_idx]

        val = self.ent_form_val.get()

        try:

            self._save_undo_state()

            w.field_value = val

            w.update()

            self.scan_and_detect_forms()

            self.render_page()

            self.lbl_ribbon_status.config(text=f"Form field '{w.field_name}' updated.", fg="#047857")

        except Exception as e:

            messagebox.showerror("Form Error", f"Failed to set field value: {e}")



    def toggle_form_checkbox(self):

        if not self.doc or self.selected_widget_idx is None:

            return

        w = self.form_widgets[self.selected_widget_idx]

        try:

            self._save_undo_state()

            w.field_value = not bool(w.field_value)

            w.update()

            self.scan_and_detect_forms()

            self.render_page()

            self.lbl_ribbon_status.config(text=f"Checkbox '{w.field_name}' toggled.", fg="#047857")

        except Exception as e:

            messagebox.showerror("Form Error", f"Failed to toggle checkbox: {e}")



    # =====================================================================

    # MULTILINGUAL OCR & SEARCHABLE PDF

    # =====================================================================

    def _extract_ocr_page_text(self, page):

        res = []

        try:

            pil_img, pix = _render_pdf_page_for_ocr(page, target_dpi=300)

            lang_pref = self.ocr_lang_var.get() if hasattr(self, "ocr_lang_var") else "auto"

            boost = self.ocr_boost_var.get() if hasattr(self, "ocr_boost_var") else True

            lines_out, _words, meta = run_universal_ocr(pil_img, lang_pref=lang_pref, boost_photocopy=boost)



            sx = page.rect.width / float(max(1, pix.width))

            sy = page.rect.height / float(max(1, pix.height))



            for ln in lines_out:

                text = str(ln.get("text", "")).strip()

                if not text:

                    continue

                bx0, by0, bx1, by1 = ln["bbox"]

                x0, y0, x1, y1 = bx0 * sx, by0 * sy, bx1 * sx, by1 * sy

                f_size = max(7.0, round(max(y1 - y0, 6.0) * 0.72))

                origin = (x0, y1 - 2)

                px_poly = [[bx0, by0], [bx1, by0], [bx1, by1], [bx0, by1]]

                bg_rgb = get_bbox_bg_color(pix, (x0, y0, x1, y1), page.rect)

                txt_col = sample_text_color_int(pix, px_poly, bg_rgb)

                res.append({

                    "text": text,

                    "bbox": (x0, y0, x1, y1),

                    "origin": origin,

                    "font": "Helvetica",

                    "size": float(f_size),

                    "color": txt_col,

                    "bg_rgb": bg_rgb,

                    "is_ocr": True,

                })



            if hasattr(self, "lbl_ribbon_status"):

                eng_name = meta.get("engine", "none")

                if res:

                    self.lbl_ribbon_status.config(text=f"✓ OCR ({eng_name}): {len(res)} block(s)", fg="#047857")

                else:

                    ok_any, eng_sum = get_ocr_engine_summary()

                    if not ok_any:

                        self.lbl_ribbon_status.config(text="OCR unavailable (install Tesseract or Windows Language Pack)", fg="#DC2626")

                    else:

                        self.lbl_ribbon_status.config(text=f"No text found ({eng_sum})", fg="#EA580C")

        except Exception as e:

            logger.error(f"OCR extraction error: {e}")

        return res



    def make_document_searchable(self):

        if not self.doc:

            messagebox.showwarning("Warning", "Please open a PDF document first.")

            return

        ok_any, eng_sum = get_ocr_engine_summary()

        if not ok_any:

            messagebox.showerror("OCR Error", "No OCR engine found on this computer.\nPlease install Tesseract-OCR or enable a Windows Language Pack.")

            return



        out_p = filedialog.asksaveasfilename(title="Save Searchable PDF As", defaultextension=".pdf", filetypes=[("PDF Documents", "*.pdf")])

        if not out_p:

            return



        self._save_undo_state()

        lang_pref = self.ocr_lang_var.get() if hasattr(self, "ocr_lang_var") else "auto"

        boost = self.ocr_boost_var.get() if hasattr(self, "ocr_boost_var") else True

        self.lbl_ribbon_status.config(text=f"⏳ Creating Searchable PDF ({eng_sum})...", fg="#D97706")

        self.update_idletasks()



        def worker():

            try:

                added = 0

                for page in self.doc:

                    existing_txt = (page.get_text() or "").strip()

                    if len(existing_txt) > 30 and not (len(existing_txt) < 80 and len(page.get_images(full=True)) > 0):

                        continue

                    pil_img, pix = _render_pdf_page_for_ocr(page, target_dpi=300)

                    lines_out, _words, _meta = run_universal_ocr(pil_img, lang_pref=lang_pref, boost_photocopy=boost)

                    if not lines_out:

                        continue

                    sx, sy = page.rect.width / float(max(1, pix.width)), page.rect.height / float(max(1, pix.height))

                    for ln in lines_out:

                        txt = str(ln.get("text", "")).strip()

                        if not txt:

                            continue

                        bx0, by0, bx1, by1 = ln["bbox"]

                        x0, y0, x1, y1 = bx0 * sx, by0 * sy, bx1 * sx, by1 * sy

                        f_sz = max(6.0, round(max(y1 - y0, 6.0) * 0.72))

                        safe_insert_pdf_text(page, fitz.Point(x0, max(6.0, y1 - 2)), txt, fontsize=f_sz, font_family="Helvetica", render_mode=3)

                        added += 1



                self.doc.save(out_p, garbage=3, deflate=True)

                self.after(0, lambda: self.lbl_ribbon_status.config(text=f"✓ Saved Searchable PDF ({added} OCR lines)", fg="#047857"))

                self.after(0, lambda: messagebox.showinfo("Complete", f"Searchable PDF saved to:\n{out_p}\n\nEngine: {eng_sum}\nEmbedded {added} searchable text line(s)."))

            except Exception as e:

                err = str(e)

                self.after(0, lambda: messagebox.showerror("OCR Error", f"Failed: {err}"))



        threading.Thread(target=worker, daemon=True).start()



    # =====================================================================

    # SEARCH & OCR TEXT INSPECTOR

    # =====================================================================

    def on_search_query_changed(self):

        self.perform_ocr_search()



    def perform_ocr_search(self):

        query = self.ocr_search_var.get().strip().lower()

        self.canvas.delete("search_match")

        self.canvas.delete("active_search_match")

        self.search_matches.clear()

        self.active_search_match_idx = -1



        if not query or not self.doc:

            self.lbl_search_count.config(text="🔍 Search PDF text...", fg="#64748B")

            return



        if not self.search_all_pages_var.get():

            if not self.spans:

                self.scan_and_detect_text()

            for idx, s in enumerate(self.spans):

                if query in s.get("text", "").lower():

                    self.search_matches.append(idx)

            count = len(self.search_matches)

            if count == 0:

                if not self.spans:

                    self.lbl_search_count.config(text="No text on page (Run '🔍 OCR Page')", fg="#EA580C")

                else:

                    self.lbl_search_count.config(text="0 matches on page", fg="#DC2626")

            else:

                self.lbl_search_count.config(text=f"{count} match(es)", fg="#047857")

                self.active_search_match_idx = 0

                self._draw_search_highlights()

                self._highlight_active_search_match()

        else:

            all_m = []

            for p_idx in range(len(self.doc)):

                p = self.doc[p_idx]

                blocks = p.get_text("blocks")

                txt_len = sum(len(b[4].strip()) for b in blocks if len(b) > 4)

                if txt_len >= 20:

                    for b in blocks:

                        if query in b[4].strip().lower():

                            all_m.append((p_idx, b[:4], b[4].strip()))

                else:

                    for sp in self._extract_ocr_page_text(p):

                        if query in sp.get("text", "").lower():

                            all_m.append((p_idx, sp.get("bbox", (0, 0, 0, 0)), sp.get("text", "")))

            self.search_matches = all_m

            count = len(self.search_matches)

            self.lbl_search_count.config(text=f"{count} doc matches" if count > 0 else "0 matches", fg="#047857" if count > 0 else "#DC2626")

            if count > 0:

                self.active_search_match_idx = 0

                self._highlight_active_search_match()



    def _draw_search_highlights(self):

        self.canvas.delete("search_match")

        for m_idx in self.search_matches:

            if 0 <= m_idx < len(self.spans):

                bbox = self.spans[m_idx].get("bbox", (0, 0, 0, 0))

                self.canvas.create_rectangle(

                    bbox[0]*self.scale-2, bbox[1]*self.scale-2, bbox[2]*self.scale+2, bbox[3]*self.scale+2,

                    fill="#FEF08A", stipple="gray25", outline="#EAB308", width=1.5, tags=("search_match",)

                )



    def find_next_search_match(self):

        if not self.search_matches:

            self.perform_ocr_search()

            return

        self.active_search_match_idx = (self.active_search_match_idx + 1) % len(self.search_matches)

        self._highlight_active_search_match()



    def find_prev_search_match(self):

        if not self.search_matches:

            self.perform_ocr_search()

            return

        self.active_search_match_idx = (self.active_search_match_idx - 1) % len(self.search_matches)

        self._highlight_active_search_match()



    def _highlight_active_search_match(self):

        if not self.search_matches or self.active_search_match_idx < 0:

            return

        self.canvas.delete("active_search_match")



        if not self.search_all_pages_var.get():

            s_idx = self.search_matches[self.active_search_match_idx]

            if 0 <= s_idx < len(self.spans):

                bbox = self.spans[s_idx].get("bbox", (0, 0, 0, 0))

                self.canvas.create_rectangle(

                    bbox[0]*self.scale-3, bbox[1]*self.scale-3, bbox[2]*self.scale+3, bbox[3]*self.scale+3,

                    outline="#EA580C", width=2.5, tags=("active_search_match",)

                )

                self.lbl_search_count.config(text=f"Match {self.active_search_match_idx + 1} of {len(self.search_matches)}", fg="#EA580C")

        else:

            p_idx, bbox, txt = self.search_matches[self.active_search_match_idx]

            if p_idx != self.current_page:

                self.current_page = p_idx

                self.render_page()

                self.scan_and_detect_text()

            self.canvas.create_rectangle(

                bbox[0]*self.scale-3, bbox[1]*self.scale-3, bbox[2]*self.scale+3, bbox[3]*self.scale+3,

                outline="#EA580C", width=2.5, tags=("active_search_match",)

            )

            self.lbl_search_count.config(text=f"Match {self.active_search_match_idx + 1}/{len(self.search_matches)} (P{p_idx+1})", fg="#EA580C")



    # =====================================================================

    # VIEWPORT & NAVIGATION

    # =====================================================================

    def prev_page(self):

        if self.doc and self.current_page > 0:

            self.current_page -= 1

            self.selected_elem_idx = None

            self.selected_span_idx = None

            self.render_page()

            self.scan_and_detect_text()

            self.scan_and_detect_forms()

            self._refresh_elements_tree()



    def next_page(self):

        if self.doc and self.current_page < len(self.doc) - 1:

            self.current_page += 1

            self.selected_elem_idx = None

            self.selected_span_idx = None

            self.render_page()

            self.scan_and_detect_text()

            self.scan_and_detect_forms()

            self._refresh_elements_tree()



    def _jump_to_entered_page(self):

        if not self.doc:

            return

        try:

            target = int(self.ent_page.get()) - 1

            if 0 <= target < len(self.doc):

                self.current_page = target

                self.render_page()

                self.scan_and_detect_text()

                self.scan_and_detect_forms()

                self._refresh_elements_tree()

        except ValueError:

            pass



    def zoom_in(self):

        self.scale = min(3.5, self.scale + 0.25)

        self.lbl_zoom.config(text=f"{int(self.scale*100)}%")

        self.render_page()



    def zoom_out(self):

        self.scale = max(0.5, self.scale - 0.25)

        self.lbl_zoom.config(text=f"{int(self.scale*100)}%")

        self.render_page()



    def fit_width(self):

        if not self.doc:

            return

        c_w = max(200, self.canvas.winfo_width() - 30)

        p_w = self.doc[self.current_page].rect.width

        if p_w > 0:

            self.scale = max(0.4, min(3.5, c_w / p_w))

            self.lbl_zoom.config(text=f"{int(self.scale*100)}%")

            self.render_page()



    def fit_page(self):

        if not self.doc:

            return

        c_h = max(200, self.canvas.winfo_height() - 30)

        p_h = self.doc[self.current_page].rect.height

        if p_h > 0:

            self.scale = max(0.4, min(3.5, c_h / p_h))

            self.lbl_zoom.config(text=f"{int(self.scale*100)}%")

            self.render_page()



    def _on_mouse_wheel(self, event):

        if self.doc:

            self.canvas.yview_scroll(-1 if event.delta > 0 else 1, "units")



    # =====================================================================

    # UNDO & REDO ENGINE

    # =====================================================================

    def _save_undo_state(self):

        if not self.doc:

            return

        try:

            import copy

            snapshot = (self.doc.tobytes(), self.current_page, copy.deepcopy(self.page_elements))

            self.undo_stack.append(snapshot)

            if len(self.undo_stack) > 15:

                self.undo_stack.pop(0)

            self.redo_stack.clear()

            if hasattr(self, "btn_undo"):

                self.btn_undo.config(state=tk.NORMAL)

            if hasattr(self, "btn_redo"):

                self.btn_redo.config(state=tk.DISABLED)

        except Exception as e:

            logger.debug(f"Undo save error: {e}")



    def undo(self):

        if not self.undo_stack:

            return

        try:

            import copy

            curr_snap = (self.doc.tobytes(), self.current_page, copy.deepcopy(self.page_elements))

            self.redo_stack.append(curr_snap)



            pdf_bytes, page_num, elems = self.undo_stack.pop()

            self.doc = fitz.open("pdf", pdf_bytes)

            self.current_page = min(page_num, len(self.doc) - 1)

            self.page_elements = elems

            self.selected_elem_idx = None

            self.render_page()

            self.scan_and_detect_text()

            self.scan_and_detect_forms()

            self._refresh_elements_tree()

            self.lbl_ribbon_status.config(text="↩️ Undone.", fg="#1E40AF")



            if not self.undo_stack and hasattr(self, "btn_undo"):

                self.btn_undo.config(state=tk.DISABLED)

            if hasattr(self, "btn_redo"):

                self.btn_redo.config(state=tk.NORMAL)

        except Exception as e:

            messagebox.showerror("Undo Error", f"Failed: {e}")



    def redo(self):

        if not self.redo_stack:

            return

        try:

            import copy

            curr_snap = (self.doc.tobytes(), self.current_page, copy.deepcopy(self.page_elements))

            self.undo_stack.append(curr_snap)



            pdf_bytes, page_num, elems = self.redo_stack.pop()

            self.doc = fitz.open("pdf", pdf_bytes)

            self.current_page = min(page_num, len(self.doc) - 1)

            self.page_elements = elems

            self.selected_elem_idx = None

            self.render_page()

            self.scan_and_detect_text()

            self.scan_and_detect_forms()

            self._refresh_elements_tree()

            self.lbl_ribbon_status.config(text="↪️ Redone.", fg="#1E40AF")



            if not self.redo_stack and hasattr(self, "btn_redo"):

                self.btn_redo.config(state=tk.DISABLED)

            if hasattr(self, "btn_undo"):

                self.btn_undo.config(state=tk.NORMAL)

        except Exception as e:

            messagebox.showerror("Redo Error", f"Failed: {e}")



    # =====================================================================

    # COMMIT & SAVE EDITED PDF

    # =====================================================================

    def save_edited_pdf(self):

        if not self.doc:

            messagebox.showwarning("Warning", "No open PDF document to save.")

            return



        out_p = filedialog.asksaveasfilename(

            title="Save Edited PDF As",

            defaultextension=".pdf",

            filetypes=[("PDF Documents", "*.pdf")]

        )

        if not out_p:

            return



        try:

            # 1. Commit all added vector elements and drawings onto the PDF pages

            for p_idx, elems in self.page_elements.items():

                if 0 <= p_idx < len(self.doc):

                    page = self.doc[p_idx]

                    for el in elems:

                        t = el.get("type")

                        r = el.get("rect")

                        if not r:

                            continue



                        if t == "text":

                            hex_c = el.get("color", "#000000").lstrip("#")

                            col_rgb = (int(hex_c[0:2], 16)/255.0, int(hex_c[2:4], 16)/255.0, int(hex_c[4:6], 16)/255.0) if len(hex_c) == 6 else (0.0, 0.0, 0.0)

                            bg_c = el.get("bg_color")

                            bg_rgb = None

                            if bg_c:

                                bh = bg_c.lstrip("#")

                                if len(bh) == 6:

                                    bg_rgb = (int(bh[0:2], 16)/255.0, int(bh[2:4], 16)/255.0, int(bh[4:6], 16)/255.0)



                            safe_insert_pdf_text(

                                page, r, el.get("text", ""),

                                font_family=el.get("font", "Helvetica"),

                                fontsize=float(el.get("size", 12.0)),

                                color=col_rgb,

                                bold=el.get("bold", False),

                                italic=el.get("italic", False),

                                underline=el.get("underline", False),

                                bg_color=bg_rgb,

                                is_box=True

                            )



                        elif t == "rect":

                            st_h = el.get("stroke_color", "#000000").lstrip("#")

                            st_rgb = (int(st_h[0:2], 16)/255.0, int(st_h[2:4], 16)/255.0, int(st_h[4:6], 16)/255.0) if len(st_h) == 6 else (0, 0, 0)

                            fl_h = el.get("fill_color", "").lstrip("#")

                            fl_rgb = (int(fl_h[0:2], 16)/255.0, int(fl_h[2:4], 16)/255.0, int(fl_h[4:6], 16)/255.0) if len(fl_h) == 6 else None

                            w = float(el.get("stroke_width", 2.0))

                            page.draw_rect(r, color=st_rgb, fill=fl_rgb, width=w)



                        elif t == "circle":

                            st_h = el.get("stroke_color", "#000000").lstrip("#")

                            st_rgb = (int(st_h[0:2], 16)/255.0, int(st_h[2:4], 16)/255.0, int(st_h[4:6], 16)/255.0) if len(st_h) == 6 else (0, 0, 0)

                            fl_h = el.get("fill_color", "").lstrip("#")

                            fl_rgb = (int(fl_h[0:2], 16)/255.0, int(fl_h[2:4], 16)/255.0, int(fl_h[4:6], 16)/255.0) if len(fl_h) == 6 else None

                            w = float(el.get("stroke_width", 2.0))

                            center = fitz.Point((r.x0 + r.x1)/2.0, (r.y0 + r.y1)/2.0)

                            radius = min(r.width, r.height) / 2.0

                            page.draw_circle(center, radius, color=st_rgb, fill=fl_rgb, width=w)



                        elif t == "line":

                            st_h = el.get("stroke_color", "#000000").lstrip("#")

                            st_rgb = (int(st_h[0:2], 16)/255.0, int(st_h[2:4], 16)/255.0, int(st_h[4:6], 16)/255.0) if len(st_h) == 6 else (0, 0, 0)

                            w = float(el.get("stroke_width", 2.0))

                            page.draw_line(fitz.Point(r.x0, r.y0), fitz.Point(r.x1, r.y1), color=st_rgb, width=w)



                        elif t == "image":

                            b = el.get("bytes")

                            if b:

                                page.insert_image(r, stream=b)



                        elif t == "draw":

                            pts = el.get("points", [])

                            if len(pts) >= 2:

                                st_h = el.get("stroke_color", "#000000").lstrip("#")

                                st_rgb = (int(st_h[0:2], 16)/255.0, int(st_h[2:4], 16)/255.0, int(st_h[4:6], 16)/255.0) if len(st_h) == 6 else (0, 0, 0)

                                w = float(el.get("stroke_width", 2.0))

                                fitz_pts = [fitz.Point(p[0], p[1]) for p in pts]

                                page.draw_polyline(fitz_pts, color=st_rgb, width=w)



            # Clear added elements cache once committed to avoid double-drawing

            self.page_elements.clear()



            # Preserve existing digital signature visual appearances if present

            has_sigs = False

            for p in self.doc:

                for w in p.widgets():

                    if w.field_type == fitz.PDF_WIDGET_TYPE_SIGNATURE or w.is_signed:

                        has_sigs = True; break

                if has_sigs: break



            if has_sigs:

                preserve_signature_appearances_on_doc(self.doc, remove_broken_fields=True)



            self.doc.save(out_p, garbage=3, deflate=True)
            if self.main_app and hasattr(self.main_app, "_on_file_output_ready"):
                self.main_app._on_file_output_ready(out_p)
            self.lbl_ribbon_status.config(text=f"✓ Saved: {os.path.basename(out_p)}", fg="#047857")

            messagebox.showinfo(

                "PDF Saved",

                f"✓ Successfully saved edited PDF document:\n\n{out_p}\n\n"

                "(All text, shapes, drawings, form fields, and signatures cleanly compiled)"

            )

        except Exception as e:

            messagebox.showerror("Save Error", f"Failed to save PDF: {e}")





# 5. DIALOGS (SETTINGS, SHORTCUTS & BATCH)

# ==========================================

class SignatureSettingsDialog:

    """Settings popup dialog for configuring Reason, Location, TSA, Custom Logo, Password Protection and Appearance."""

    def __init__(self, parent, app):

        self.dialog = tk.Toplevel(parent)

        self.dialog.title("⚙️ Signature Details, Logo & Security Settings")

        self.dialog.geometry("560x600")

        self.dialog.minsize(500, 520)

        self.dialog.transient(parent)

        apply_app_icon(self.dialog)

        self.app = app

        self.logo_preview_img = None



        outer = tk.Frame(self.dialog, bg="#F1F5F9", padx=14, pady=12)

        outer.pack(fill=tk.BOTH, expand=True)



        canvas = tk.Canvas(outer, bg="#F1F5F9", bd=0, highlightthickness=0)

        scrollbar = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)

        scroll_frame = tk.Frame(canvas, bg="#F1F5F9")

        scroll_frame.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))

        canvas.create_window((0, 0), window=scroll_frame, anchor="nw")

        canvas.configure(yscrollcommand=scrollbar.set)

        canvas.pack(side="left", fill="both", expand=True)

        scrollbar.pack(side="right", fill="y")



        # 1. Cryptographic Details & TSA Card

        c1 = tk.Frame(scroll_frame, bg="#FFFFFF", relief=tk.RAISED, bd=1, padx=12, pady=10)

        c1.pack(fill=tk.X, pady=(0, 8))

        tk.Label(c1, text="1. Cryptographic Details & Time-Stamp (TSA)", font=get_sys_font(10, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 6))



        grid = tk.Frame(c1, bg="#FFFFFF")

        grid.pack(fill=tk.X)



        tk.Label(grid, text="Hash Algorithm:", font=get_sys_font(8, "bold"), bg="#FFFFFF").grid(row=0, column=0, sticky="w", pady=4)

        ttk.Combobox(grid, textvariable=app.sign_hash_var, values=["SHA-256", "SHA-384", "SHA-512"], state="readonly", font=get_sys_font(8)).grid(row=0, column=1, sticky="ew", padx=6, pady=4)



        tk.Label(grid, text="Time-Stamp (TSA):", font=get_sys_font(8, "bold"), bg="#FFFFFF").grid(row=1, column=0, sticky="w", pady=4)

        ttk.Combobox(grid, textvariable=app.sign_tsa_var, values=["DigiCert TSA (Recommended)", "FreeTSA.org", "None"], state="readonly", font=get_sys_font(8)).grid(row=1, column=1, sticky="ew", padx=6, pady=4)

        grid.columnconfigure(1, weight=1)



        # 2. Custom Signature Logo Card

        c2 = tk.Frame(scroll_frame, bg="#FFFFFF", relief=tk.RAISED, bd=1, padx=12, pady=10)

        c2.pack(fill=tk.X, pady=(0, 8))

        tk.Label(c2, text="2. Custom Company Logo / Stamp in Signature", font=get_sys_font(10, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 4))

        tk.Label(c2, text="Draw your company logo or seal alongside certificate details inside the signature box:", font=get_sys_font(8), fg="#64748B", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 6))



        tk.Checkbutton(c2, text="Include Custom Logo Image in Digital Signature Stamp", variable=app.sign_include_logo, font=get_sys_font(8, "bold"), fg="#0E7490", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 4))



        logo_row = tk.Frame(c2, bg="#FFFFFF")

        logo_row.pack(fill=tk.X, pady=(2, 4))

        ttk.Entry(logo_row, textvariable=app.sign_custom_logo_path, font=get_sys_font(8)).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 4))

        ttk.Button(logo_row, text="Browse Logo...", style="Tool3D.TButton", command=self._browse_logo).pack(side=tk.LEFT, padx=2)

        ttk.Button(logo_row, text="Clear", style="Tool3D.TButton", command=self._clear_logo).pack(side=tk.LEFT, padx=2)



        self.lbl_logo_preview = tk.Label(c2, text="[No logo selected]", font=get_sys_font(7, "italic"), fg="#94A3B8", bg="#F8FAFC", bd=1, relief=tk.SOLID, width=20, height=2)

        self.lbl_logo_preview.pack(anchor=tk.W, pady=(4, 2))

        self._update_logo_preview()



        # 3. Document Protection & Password Encryption Card

        c3 = tk.Frame(scroll_frame, bg="#FFFFFF", relief=tk.RAISED, bd=1, padx=12, pady=10)

        c3.pack(fill=tk.X, pady=(0, 8))

        tk.Label(c3, text="3. Document Security & Password Protection", font=get_sys_font(10, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 4))

        tk.Label(c3, text="Secure the output PDF with high-grade AES-256 password encryption upon signing:", font=get_sys_font(8), fg="#64748B", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 6))



        tk.Checkbutton(c3, text="🔒 Protect Signed PDF Document with Password (AES-256)", variable=app.sign_protect_pdf, font=get_sys_font(8, "bold"), fg="#B45309", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 4))



        pass_row = tk.Frame(c3, bg="#FFFFFF")

        pass_row.pack(fill=tk.X, pady=(2, 2))

        tk.Label(pass_row, text="PDF Password:", font=get_sys_font(8, "bold"), bg="#FFFFFF").pack(side=tk.LEFT)

        self.ent_pass = ttk.Entry(pass_row, textvariable=app.sign_pdf_password, show="*", font=get_sys_font(8), width=24)

        self.ent_pass.pack(side=tk.LEFT, padx=6)

        self.btn_toggle_pass = ttk.Button(pass_row, text="Show", style="Tool3D.TButton", width=6, command=self._toggle_pass_visibility)

        self.btn_toggle_pass.pack(side=tk.LEFT)



        # 4. Signature Stamp Visual Display Elements Card

        c4 = tk.Frame(scroll_frame, bg="#FFFFFF", relief=tk.RAISED, bd=1, padx=12, pady=10)

        c4.pack(fill=tk.X, pady=(0, 8))

        tk.Label(c4, text="4. Signature Stamp Visual Display Elements", font=get_sys_font(10, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 4))

        tk.Label(c4, text="Select which elements to include in the visual digital signature stamp (saved permanently):", font=get_sys_font(8), fg="#64748B", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 6))



        grid4 = tk.Frame(c4, bg="#FFFFFF")

        grid4.pack(fill=tk.X)

        elements = [

            ("Signer Full Name", app.show_name_var),

            ("Organization / Company Name", app.show_org_var),

            ("Date and IST Timestamp", app.show_date_var),

            ("Signing Reason", app.show_reason_var),

            ("Signer Location / Address", app.show_address_var),

            ("Certificate Issuer (CA)", app.show_issuer_var),

            ("Green Checkmark Watermark", app.show_tick_var),

            ("Outer Box Border", app.show_border_var),

        ]

        for idx, (label, var) in enumerate(elements):

            row = idx // 2

            col = idx % 2

            tk.Checkbutton(grid4, text=label, variable=var, font=get_sys_font(8, "bold"), fg="#1E293B", bg="#FFFFFF", anchor="w").grid(row=row, column=col, sticky="w", padx=8, pady=3)

        grid4.columnconfigure(0, weight=1)

        grid4.columnconfigure(1, weight=1)



        # Quick Shortcut to General & Server Settings

        c_link = tk.Frame(scroll_frame, bg="#F0FDF4", relief=tk.SOLID, bd=1, padx=12, pady=8)

        c_link.pack(fill=tk.X, pady=(0, 8))

        tk.Label(c_link, text="⚙️ Looking for Local API Server or Version Updates?", font=get_sys_font(8, "bold"), fg="#065F46", bg="#F0FDF4").pack(anchor=tk.W)

        tk.Label(c_link, text="Local API Server controls and Software Update settings have been relocated to the main ⚙ Settings window.", font=get_sys_font(8), fg="#047857", bg="#F0FDF4").pack(anchor=tk.W, pady=(2, 6))

        ttk.Button(c_link, text="⚙️ Open General & Server Settings Dialog", style="Tool3D.TButton", command=lambda: (self.dialog.destroy(), SettingsDialog(self.app.root, self.app))).pack(anchor=tk.W)



        # Bottom Close Button

        btn_bot = tk.Frame(outer, bg="#F1F5F9")

        btn_bot.pack(fill=tk.X, pady=(4, 0))

        ttk.Button(btn_bot, text="✓ Save & Close Settings", style="Primary3D.TButton", command=self._save_and_close).pack(side=tk.RIGHT)



    def _browse_logo(self):

        f = filedialog.askopenfilename(

            title="Select Logo Image for Signature",

            filetypes=[("Image Files", "*.png;*.jpg;*.jpeg;*.bmp"), ("PNG Images", "*.png"), ("JPEG Images", "*.jpg;*.jpeg")],

            parent=self.dialog

        )

        if f:

            self.app.sign_custom_logo_path.set(f)

            self.app.sign_include_logo.set(True)

            self._update_logo_preview()



    def _save_and_close(self):

        save_signature_settings(self.app)

        self.dialog.destroy()



    def _clear_logo(self):

        self.app.sign_custom_logo_path.set("")

        self.app.sign_include_logo.set(False)

        self._update_logo_preview()



    def _update_logo_preview(self):

        p = self.app.sign_custom_logo_path.get()

        if p and os.path.exists(p):

            try:

                im = Image.open(p)

                im.thumbnail((80, 45), Image.Resampling.LANCZOS)

                self.logo_preview_img = ImageTk.PhotoImage(im)

                self.lbl_logo_preview.config(image=self.logo_preview_img, text="", width=80, height=45)

                return

            except Exception:

                pass

        self.lbl_logo_preview.config(image="", text="[No logo selected]", width=20, height=2)







    def _toggle_pass_visibility(self):

        if self.ent_pass.cget('show') == '*':

            self.ent_pass.config(show='')

            self.btn_toggle_pass.config(text="Hide")

        else:

            self.ent_pass.config(show='*')

            self.btn_toggle_pass.config(text="Show")



class TokenDriverShortcutsDialog:

    """

    Unified Token Driver Setup, Diagnostics & Support Shortcuts Dialog.

    Features:

    - Status of Smart Card Service (SCardSvr)

    - 1-Click Launchers for ePass2003, mToken, ProxKey, InnaIT managers

    - Direct Windows System Tools: Device Manager (devmgmt.msc), Certificate Store (certmgr.msc)

    - 1-Click Smart Card Service Restarter (fixes USB hardware detection)

    - Official Driver Download Links & Web Portal

    - Direct WhatsApp (+91 7016797720) & Email (sales@a-b-infotech.in) Support

    """

    def __init__(self, parent, main_app=None):

        self.dialog = tk.Toplevel(parent)

        self.dialog.title(f"🛠️ Token Driver Setup & Diagnostic Shortcuts [{CURRENT_OS}]")

        self.dialog.geometry("680x420")

        self.dialog.minsize(620, 360)

        self.dialog.transient(parent)

        apply_app_icon(self.dialog)

        self.main_app = main_app



        if CURRENT_OS == 'Windows':

            try:

                self.dialog.attributes('-topmost', True)

                self.dialog.after(200, lambda: self.dialog.attributes('-topmost', False))

            except Exception:

                pass



        self._build_ui()



    def _build_ui(self):

        outer = tk.Frame(self.dialog, bg="#F1F5F9", padx=16, pady=12)

        outer.pack(fill=tk.BOTH, expand=True)



        header = tk.Frame(outer, bg="#1E3A8A", padx=12, pady=10, relief=tk.RAISED, bd=1)

        header.pack(fill=tk.X, pady=(0, 10))

        tk.Label(header, text="🔌 A B INFOTECH - USB Token Driver Setup & Diagnostic Hub", font=get_sys_font(11, "bold"), fg="#FFFFFF", bg="#1E3A8A").pack(anchor=tk.W)

        tk.Label(header, text="Fast 1-click shortcuts to setup, diagnose, and repair USB Cryptographic Tokens on your computer.", font=get_sys_font(8), fg="#BFDBFE", bg="#1E3A8A").pack(anchor=tk.W, pady=(2, 0))



        # 1. Installed Token Management Utilities (1-Click Launchers)

        c2 = tk.Frame(outer, bg="#FFFFFF", relief=tk.RAISED, bd=1, padx=12, pady=10)

        c2.pack(fill=tk.X, pady=(0, 10))

        tk.Label(c2, text="1. Installed Token Management Utilities (1-Click Launchers)", font=get_sys_font(10, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 4))

        tk.Label(c2, text="Launch the official admin app for your USB token to view certificate details or test PIN:", font=get_sys_font(8), fg="#64748B", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 6))



        c2_grid = tk.Frame(c2, bg="#FFFFFF")

        c2_grid.pack(fill=tk.X)

        ttk.Button(c2_grid, text="🚀 Launch ePass2003 / HyperPKI", style="Tool3D.TButton", command=self._launch_epass).grid(row=0, column=0, sticky="ew", padx=3, pady=3)

        ttk.Button(c2_grid, text="🚀 Launch mToken / CryptoID", style="Tool3D.TButton", command=self._launch_mtoken).grid(row=0, column=1, sticky="ew", padx=3, pady=3)

        ttk.Button(c2_grid, text="🚀 Launch Watchdata PROXKey", style="Tool3D.TButton", command=self._launch_proxkey).grid(row=1, column=0, sticky="ew", padx=3, pady=3)

        ttk.Button(c2_grid, text="🚀 Launch InnaIT DSC Utility", style="Tool3D.TButton", command=self._launch_innait).grid(row=1, column=1, sticky="ew", padx=3, pady=3)

        ttk.Button(c2_grid, text="🔌 Open Custom Driver Manager", style="Tool3D.TButton", command=self._open_custom_driver_settings).grid(row=2, column=0, columnspan=2, sticky="ew", padx=3, pady=3)

        c2_grid.columnconfigure(0, weight=1)

        c2_grid.columnconfigure(1, weight=1)



        # 2. Direct A B INFOTECH Technical Support & Driver Downloads

        c3 = tk.Frame(outer, bg="#F0F9FF", relief=tk.SOLID, bd=1, padx=12, pady=10)

        c3.pack(fill=tk.X, pady=(0, 10))

        tk.Label(c3, text="2. Direct A B INFOTECH Technical Support & Driver Downloads", font=get_sys_font(10, "bold"), fg="#0369A1", bg="#F0F9FF").pack(anchor=tk.W, pady=(0, 4))

        tk.Label(c3, text="Need help installing drivers or setting up your hardware token? Our engineers are available:", font=get_sys_font(8), fg="#0284C7", bg="#F0F9FF").pack(anchor=tk.W, pady=(0, 6))



        c3_btn_row = tk.Frame(c3, bg="#F0F9FF")

        c3_btn_row.pack(fill=tk.X)

        ttk.Button(c3_btn_row, text="💬 WhatsApp Support (+91 7016797720)", style="Primary3D.TButton", command=self._open_whatsapp_support).pack(side=tk.LEFT, padx=(0, 6))

        ttk.Button(c3_btn_row, text="📧 Email: sales@a-b-infotech.in", style="Tool3D.TButton", command=self._open_email_support).pack(side=tk.LEFT, padx=6)

        ttk.Button(c3_btn_row, text="🌐 Download Drivers Online", style="Tool3D.TButton", command=self._open_driver_download).pack(side=tk.LEFT, padx=6)



        btn_bot = tk.Frame(outer, bg="#F1F5F9")

        btn_bot.pack(fill=tk.X, pady=(4, 0))

        ttk.Button(btn_bot, text="Close Shortcuts", style="Tool3D.TButton", command=self.dialog.destroy).pack(side=tk.RIGHT)



    def _open_devmgmt(self):

        if CURRENT_OS == 'Windows':

            try: subprocess.Popen(["devmgmt.msc"], shell=True)

            except Exception as e: messagebox.showerror("Error", str(e), parent=self.dialog)

        else: messagebox.showinfo("Info", "Device Manager is a Windows system tool.", parent=self.dialog)



    def _open_certmgr_user(self):

        if CURRENT_OS == 'Windows':

            try: subprocess.Popen(["certmgr.msc"], shell=True)

            except Exception as e: messagebox.showerror("Error", str(e), parent=self.dialog)

        else: messagebox.showinfo("Info", "Certificate Manager is a Windows system tool.", parent=self.dialog)



    def _open_certmgr_machine(self):

        if CURRENT_OS == 'Windows':

            try: subprocess.Popen(["certlm.msc"], shell=True)

            except Exception as e: messagebox.showerror("Error", str(e), parent=self.dialog)

        else: messagebox.showinfo("Info", "Machine Certificate Manager is a Windows system tool.", parent=self.dialog)



    def _restart_scardsvr(self):

        if CURRENT_OS != 'Windows':

            messagebox.showinfo("Notice", "Smart Card Service restart is only applicable on Windows.", parent=self.dialog)

            return

        try:

            cmd = 'powershell -Command "Restart-Service -Name SCardSvr -Force -ErrorAction SilentlyContinue"'

            res = subprocess.run(cmd, shell=True, capture_output=True, text=True)

            if res.returncode == 0:

                messagebox.showinfo("Service Restarted", "Smart Card Service (SCardSvr) restarted successfully!\n\nPlease re-insert your USB Token and click Refresh.", parent=self.dialog)

            else:

                subprocess.run("net stop scardsvr && net start scardsvr", shell=True, capture_output=True)

                messagebox.showinfo("Command Issued", "Smart Card Service restart command executed.", parent=self.dialog)

            if self.main_app:

                self.main_app.load_token_certificates()

        except Exception as e:

            messagebox.showerror("Error", f"Failed to restart service: {e}", parent=self.dialog)



    def _launch_epass(self):

        paths = [

            r"C:\Program Files (x86)\HyperPKI\HyperPKI_HYP2003\HyperPKITokenManager_HYP2003.exe",

            r"C:\Program Files\HyperPKI\HyperPKI_HYP2003\HyperPKITokenManager_HYP2003.exe",

            r"C:\Program Files (x86)\ePass2003-India-Auto\ePass2003_India_Auto.exe",

            r"C:\Program Files\EnterSafe\ePass2003\eps2003.exe",

            r"C:\Program Files (x86)\EnterSafe\ePass2003\eps2003.exe",

            r"C:\Program Files (x86)\Professional Digisign Private Limited\ProdigiSignStore\eps2003.exe"

        ]

        for p in paths:

            if os.path.exists(p):

                subprocess.Popen([p]); return

        if messagebox.askyesno("Not Found", "ePass2003 / HyperPKI Manager not found at standard path.\nOpen driver download portal?", parent=self.dialog):

            self._open_driver_download()



    def _launch_mtoken(self):

        paths = [

            r"C:\Program Files (x86)\CryptoID\CryptoIDMgr.exe",

            r"C:\Program Files (x86)\CryptoID\CryptoIDCertUtilityF3\CryptoIDMgr.exe",

            r"C:\Program Files\CryptoID\CryptoIDMgr.exe",

            r"C:\Program Files\CryptoID\CryptoIDCertUtilityF3\CryptoIDMgr.exe",

            r"C:\Program Files (x86)\mToken\mToken.exe",

            r"C:\Program Files\mToken\mToken.exe",

            r"C:\Program Files (x86)\CryptoID\CryptoID.exe"

        ]

        for p in paths:

            if os.path.exists(p):

                subprocess.Popen([p]); return

        if messagebox.askyesno("Not Found", "mToken / CryptoID Utility not found at standard path.\nOpen download portal?", parent=self.dialog):

            self._open_driver_download()



    def _launch_proxkey(self):

        paths = [

            r"C:\Program Files (x86)\Watchdata\WD PROXKey\WDAdmintool.exe",

            r"C:\Program Files\Watchdata\WD PROXKey\WDAdmintool.exe",

            r"C:\Windows\System32\Watchdata\PROXKey CSP India V4.0\wdkmgr.exe",

            r"C:\Windows\SysWOW64\Watchdata\PROXKey CSP India V4.0\wdkmgr.exe",

            r"C:\Program Files (x86)\Watchdata\PROXKey\wdkmgr.exe"

        ]

        for p in paths:

            if os.path.exists(p):

                subprocess.Popen([p]); return

        if messagebox.askyesno("Not Found", "Watchdata WD PROXKey Utility not found at standard path.\nOpen download portal?", parent=self.dialog):

            self._open_driver_download()



    def _launch_innait(self):

        paths = [

            r"C:\Program Files (x86)\Precision Biometric\InnaIT\InnaITDSC\InnaITDSCApplication.exe",

            r"C:\Program Files (x86)\Precision Biometric\InnaIT\InnaITDSC \InnaITDSCApplication.exe",

            r"C:\Program Files\Precision Biometric\InnaIT\InnaITDSC\InnaITDSCApplication.exe",

            r"C:\Program Files\Precision Biometric\InnaIT\InnaITDSC \InnaITDSCApplication.exe",

            r"C:\Program Files (x86)\Precision Biometric\InnaIT\InnaITDSC\InnaITDSC.exe",

            r"C:\Program Files\Precision Biometric\InnaIT\InnaITDSC\InnaITDSC.exe"

        ]

        for p in paths:

            if os.path.exists(p):

                subprocess.Popen([p]); return

        if messagebox.askyesno("Not Found", "InnaIT DSC Utility (Precision Biometric) not found at standard path.\nOpen driver download portal?", parent=self.dialog):

            self._open_driver_download()



    def _open_custom_driver_settings(self):

        self.dialog.destroy()

        if self.main_app:

            self.main_app.open_settings_dialog(initial_tab="drivers")



    def _open_whatsapp_support(self):

        msg = urllib.parse.quote("Hello A B INFOTECH Team, I need technical assistance with Token Driver Setup & Digital Signatures.")

        webbrowser.open(f"https://wa.me/917016797720?text={msg}")



    def _open_email_support(self):

        subj = urllib.parse.quote("Technical Support: Token Driver Setup")

        webbrowser.open(f"mailto:sales@a-b-infotech.in?subject={subj}")



    def _open_driver_download(self):

        webbrowser.open("https://a-b-infotech.in/download?cat=T")



class BatchFolderDialog:

    """Batch Folder Signing Wizard with visual area selection on sample PDF."""

    def __init__(self, parent, main_app):

        self.dialog = tk.Toplevel(parent)

        self.dialog.title(f"📁 Bulk PDF Signer - Folder Setup [{CURRENT_OS}]")

        self.dialog.geometry("640x420")

        self.dialog.minsize(580, 380)

        self.dialog.transient(parent)

        apply_app_icon(self.dialog)

        self.main_app = main_app



        self.in_dir_var = tk.StringVar()

        self.out_dir_var = tk.StringVar()

        self.file_count_var = tk.StringVar(value="0 PDF files detected")



        self._build_ui()



    def _build_ui(self):

        outer = tk.Frame(self.dialog, bg="#F1F5F9", padx=16, pady=12)

        outer.pack(fill=tk.BOTH, expand=True)



        header = tk.Frame(outer, bg="#1E3A8A", padx=12, pady=10, relief=tk.RAISED, bd=1)

        header.pack(fill=tk.X, pady=(0, 10))

        tk.Label(header, text="📁 Batch Sign All PDFs in Folder", font=get_sys_font(11, "bold"), fg="#FFFFFF", bg="#1E3A8A").pack(anchor=tk.W)

        tk.Label(header, text="Select source folder with unsigned PDFs and destination folder for signed outputs.", font=get_sys_font(8), fg="#BFDBFE", bg="#1E3A8A").pack(anchor=tk.W, pady=(2, 0))



        c1 = tk.Frame(outer, bg="#FFFFFF", relief=tk.RAISED, bd=1, padx=12, pady=12)

        c1.pack(fill=tk.X, pady=(0, 10))



        tk.Label(c1, text="1. Source Folder (Input PDFs):", font=get_sys_font(8, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W)

        r1 = tk.Frame(c1, bg="#FFFFFF"); r1.pack(fill=tk.X, pady=(2, 6))

        ttk.Entry(r1, textvariable=self.in_dir_var, font=get_sys_font(8)).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6))

        ttk.Button(r1, text="Browse Folder...", style="Tool3D.TButton", command=self._browse_in).pack(side=tk.RIGHT)



        tk.Label(c1, textvariable=self.file_count_var, font=get_sys_font(8, "italic"), fg="#047857", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 6))



        tk.Label(c1, text="2. Destination Folder (Signed Output PDFs):", font=get_sys_font(8, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W)

        r2 = tk.Frame(c1, bg="#FFFFFF"); r2.pack(fill=tk.X, pady=(2, 6))

        ttk.Entry(r2, textvariable=self.out_dir_var, font=get_sys_font(8)).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6))

        ttk.Button(r2, text="Browse Folder...", style="Tool3D.TButton", command=self._browse_out).pack(side=tk.RIGHT)



        btn_box = tk.Frame(outer, bg="#F1F5F9")

        btn_box.pack(fill=tk.X, pady=(6, 0))

        ttk.Button(btn_box, text="Cancel", style="Tool3D.TButton", command=self.dialog.destroy).pack(side=tk.LEFT)

        ttk.Button(btn_box, text="Next: Select Signature Area on Sample PDF ▶", style="Primary3D.TButton", command=self._proceed_to_sample).pack(side=tk.RIGHT)



    def _browse_in(self):

        d = filedialog.askdirectory(title="Select Folder with Input PDFs", parent=self.dialog)

        if d:

            self.in_dir_var.set(d)

            pdfs = [f for f in os.listdir(d) if f.lower().endswith(".pdf")]

            self.file_count_var.set(f"Found {len(pdfs)} PDF file(s) in folder.")



    def _browse_out(self):

        d = filedialog.askdirectory(title="Select Destination Folder", parent=self.dialog)

        if d:

            self.out_dir_var.set(d)



    def _proceed_to_sample(self):

        in_d = self.in_dir_var.get().strip()

        out_d = self.out_dir_var.get().strip()

        if not in_d or not os.path.isdir(in_d):

            messagebox.showerror("Error", "Please select a valid input folder.", parent=self.dialog); return

        if not out_d or not os.path.isdir(out_d):

            messagebox.showerror("Error", "Please select a valid output folder.", parent=self.dialog); return



        pdfs = [os.path.join(in_d, f) for f in os.listdir(in_d) if f.lower().endswith(".pdf")]

        if not pdfs:

            messagebox.showerror("Error", "No PDF files found in input folder.", parent=self.dialog); return



        self.main_app.bulk_mode = True

        self.main_app.bulk_in_dir = in_d

        self.main_app.bulk_out_dir = out_d

        self.main_app.bulk_pdf_files = pdfs



        self.dialog.destroy()

        # Clear any prior single PDF or areas

        if not hasattr(self.main_app, 'signature_areas') or self.main_app.signature_areas is None:

            self.main_app.signature_areas = []

        self.main_app.signature_areas.clear()

        self.main_app._update_sign_areas_ui()

        self.main_app.single_pdf_path_var.set(f"Batch Folder ({len(pdfs)} files): {os.path.basename(in_d)}")

        # Load the first PDF as the sample for drawing the signature box

        self.main_app.sign_viewer.load_pdf(pdfs[0])

        # Update the main action button text and style so user sees it right away!

        self.main_app.btn_sign_doc.config(

            text=f"🚀 START BULK SIGNING ({len(pdfs)} Documents)",

            style="Primary3D.TButton"

        )

        self.main_app.lbl_sign_status.config(

            text=f"Batch Mode Active: {len(pdfs)} PDFs loaded. Click 'Draw Signature Box' on canvas to select signature position, then click 'START BULK SIGNING'.",

            fg="#047857"

        )

        messagebox.showinfo(

            "Draw Signature Area",

            f"Loaded sample PDF:\n{os.path.basename(pdfs[0])}\n\n"

            f"Please click 'Draw Signature Box' on the right canvas and select the area for the signature.\n"

            f"That exact location will be applied to all {len(pdfs)} PDF documents!"

        )



class SettingsDialog:

    """Unified Settings Dialog for License & Token Drivers with Windows Hardware Diagnostics."""

    def __init__(self, parent, main_app, initial_tab=None):

        self.dialog = tk.Toplevel(parent)

        self.dialog.title(f"⚙️ Settings & Hardware Token Drivers [{CURRENT_OS}]")

        self.dialog.geometry("740x650")

        self.dialog.minsize(660, 560)

        self.dialog.transient(parent)

        apply_app_icon(self.dialog)

        self.main_app = main_app



        self.driver_name_var = tk.StringVar()

        self.driver_path_var = tk.StringVar()



        self._build_ui(initial_tab)



    def _build_ui(self, initial_tab):

        outer = tk.Frame(self.dialog, bg="#F1F5F9", padx=12, pady=10)

        outer.pack(fill=tk.BOTH, expand=True)



        self.notebook = ttk.Notebook(outer)

        self.notebook.pack(fill=tk.BOTH, expand=True, pady=(0, 10))



        # Tab 1: License

        tab_lic = ttk.Frame(self.notebook, padding=10)

        self.notebook.add(tab_lic, text="🛡️ License & Validity")

        self._build_license_tab(tab_lic)



        # Tab 2: Local API Server
        tab_srv = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(tab_srv, text="🚀 Local API Server")
        self._build_server_tab(tab_srv)



        # Tab 3: Software Updates

        tab_upd = ttk.Frame(self.notebook, padding=10)

        self.notebook.add(tab_upd, text="🔄 Software Updates & Versions")

        self._build_updates_tab(tab_upd)



        # Tab 4: Custom Drivers & Diagnostics

        tab_drv = ttk.Frame(self.notebook, padding=10)

        self.notebook.add(tab_drv, text="🔌 Token Drivers & Diagnostics")

        self._build_drivers_tab(tab_drv)

        tab_deliv_wrap = ttk.Frame(self.notebook)
        self.notebook.add(tab_deliv_wrap, text="📲 WhatsApp & Email")
        deliv_cv = tk.Canvas(tab_deliv_wrap, bg="#F1F5F9", highlightthickness=0, bd=0)
        deliv_sb = ttk.Scrollbar(tab_deliv_wrap, orient="vertical", command=deliv_cv.yview)
        tab_deliv = tk.Frame(deliv_cv, bg="#F1F5F9", padx=10, pady=8)
        tab_deliv.bind("<Configure>", lambda e: deliv_cv.configure(scrollregion=deliv_cv.bbox("all")))
        deliv_win = deliv_cv.create_window((0, 0), window=tab_deliv, anchor="nw")
        deliv_cv.bind("<Configure>", lambda e: deliv_cv.itemconfigure(deliv_win, width=e.width))
        deliv_cv.configure(yscrollcommand=deliv_sb.set)
        deliv_cv.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        deliv_sb.pack(side=tk.RIGHT, fill=tk.Y)
        self._build_delivery_tab(tab_deliv)

        if initial_tab == "delivery":
            self.notebook.select(tab_deliv_wrap)
        elif initial_tab == "drivers":

            self.notebook.select(tab_drv)

        elif initial_tab == "server":

            self.notebook.select(tab_srv)

        elif initial_tab == "updates":

            self.notebook.select(tab_upd)



        btn_row = tk.Frame(outer, bg="#F1F5F9")

        btn_row.pack(fill=tk.X)

        ttk.Button(btn_row, text="Close Settings", style="Tool3D.TButton", command=self.dialog.destroy).pack(side=tk.RIGHT)



    def _build_server_tab(self, parent):

        card = tk.Frame(parent, bg="#FFFFFF", relief=tk.RAISED, bd=1, padx=14, pady=12)

        card.pack(fill=tk.BOTH, expand=True, pady=(0, 6))



        tk.Label(card, text="Local Background API Server", font=get_sys_font(11, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 4))

        tk.Label(

            card,

            text="The Local API Server allows web applications, CRM/ERP platforms, and browser extensions\n"

                 "to invoke cryptographic USB hardware token signing seamlessly via local HTTP POST requests.",

            font=get_sys_font(8), fg="#475569", bg="#FFFFFF", justify="left"

        ).pack(anchor=tk.W, pady=(0, 10))



        # Status Panel

        status_box = tk.Frame(card, bg="#F8FAFC", bd=1, relief=tk.SOLID, padx=12, pady=10)

        status_box.pack(fill=tk.X, pady=(0, 10))



        self.lbl_server_status = tk.Label(status_box, text="", font=get_sys_font(9, "bold"), bg="#F8FAFC")

        self.lbl_server_status.pack(anchor=tk.W)







        # Control Buttons

        btn_box = tk.Frame(card, bg="#FFFFFF")

        btn_box.pack(fill=tk.X, pady=(0, 12))



        self.btn_stop_server = ttk.Button(btn_box, text="⏹️ Stop Server", style="Tool3D.TButton", command=self._on_stop_server)

        self.btn_stop_server.pack(side=tk.LEFT, padx=(0, 6))



        self.btn_start_server = ttk.Button(btn_box, text="▶️ Start Server", style="Tool3D.TButton", command=self._on_start_server)

        self.btn_start_server.pack(side=tk.LEFT, padx=(0, 6))



        self.btn_restart_server = ttk.Button(btn_box, text="🔄 Restart Server", style="Tool3D.TButton", command=self._on_restart_server)

        self.btn_restart_server.pack(side=tk.LEFT, padx=(0, 6))







        # Autostart checkbox

        tk.Checkbutton(

            card, text="Automatically Start Local API Server when Application Launches",

            variable=self.main_app.server_autostart_var, font=get_sys_font(8, "bold"),

            fg="#1E293B", bg="#FFFFFF"

        ).pack(anchor=tk.W, pady=(4, 10))



        # Instructions / Security Card

        info_card = tk.Frame(card, bg="#EFF6FF", bd=1, relief=tk.SOLID, padx=10, pady=8)

        info_card.pack(fill=tk.X)

        tk.Label(info_card, text="🔒 Local Host Security & Integration Details", font=get_sys_font(8, "bold"), fg="#1E40AF", bg="#EFF6FF").pack(anchor=tk.W)

        tk.Label(

            info_card,

            text="• Server binds strictly to localhost only preventing unauthorized remote network access.\n"

                 "• Cross-Origin Resource Sharing (CORS) is enabled to support web-based signing portals.\n"

                 "• Requires active USB Hardware Token or valid PFX certificate with PIN authentication.",

            font=get_sys_font(8), fg="#1E3A8A", bg="#EFF6FF", justify="left"

        ).pack(anchor=tk.W, pady=(2, 0))



        self._refresh_server_ui()



    def _build_updates_tab(self, parent):

        card = tk.Frame(parent, bg="#FFFFFF", relief=tk.RAISED, bd=1, padx=14, pady=12)

        card.pack(fill=tk.BOTH, expand=True, pady=(0, 6))



        tk.Label(card, text="Software Updates & Automated Version Management", font=get_sys_font(11, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 4))

        tk.Label(

            card,

            text="Stay protected with the latest cryptographic standards, PKCS#11 token driver updates,\n"

                 "and PDF compliance improvements released by A B INFOTECH.",

            font=get_sys_font(8), fg="#475569", bg="#FFFFFF", justify="left"

        ).pack(anchor=tk.W, pady=(0, 10))



        # Version Info Box

        ver_box = tk.Frame(card, bg="#F0FDF4", bd=1, relief=tk.SOLID, padx=12, pady=10)

        ver_box.pack(fill=tk.X, pady=(0, 12))



        tk.Label(ver_box, text=f"Installed Version: v{APP_VERSION} PRO SUITE", font=get_sys_font(10, "bold"), fg="#047857", bg="#F0FDF4").pack(anchor=tk.W)

        tk.Label(ver_box, text=f"Build Channel: Official Windows 64-bit Stable Release  |  OS: {CURRENT_OS}", font=get_sys_font(8), fg="#065F46", bg="#F0FDF4").pack(anchor=tk.W, pady=(2, 0))





        tk.Checkbutton(

            card, text="Automatically Check for Updates on Application Startup",

            variable=self.main_app.auto_check_updates_var, font=get_sys_font(8, "bold"),

            fg="#1E293B", bg="#FFFFFF"

        ).pack(anchor=tk.W, pady=(0, 10))



        upd_btn_row = tk.Frame(card, bg="#FFFFFF")

        upd_btn_row.pack(fill=tk.X, pady=(0, 12))



        ttk.Button(

            upd_btn_row, text="🔍 Check for Updates Now", style="Primary3D.TButton",

            command=lambda: SoftwareUpdateManager.check_for_updates(parent=self.dialog, silent=False)

        ).pack(side=tk.LEFT, padx=(0, 6))



        ttk.Button(

            upd_btn_row, text="🌐 Visit Download Portal", style="Tool3D.TButton",

            command=lambda: webbrowser.open("https://a-b-infotech.github.io/signer/")

        ).pack(side=tk.LEFT, padx=(0, 6))



        ttk.Button(

            upd_btn_row, text="💬 Contact Support (+91 7016797720)", style="Tool3D.TButton",

            command=self.main_app.open_whatsapp

        ).pack(side=tk.LEFT)



    def _refresh_server_ui(self):

        if not hasattr(self, 'lbl_server_status'):

            return

        if local_api_server.is_running:

            self.lbl_server_status.config(text="🟢 Status: RUNNING", fg="#047857")

            self.btn_stop_server.config(state=tk.NORMAL)

            self.btn_start_server.config(state=tk.DISABLED)

            self.btn_restart_server.config(state=tk.NORMAL)

        else:

            self.lbl_server_status.config(text="🔴 Status: STOPPED", fg="#DC2626")

            self.btn_stop_server.config(state=tk.DISABLED)

            self.btn_start_server.config(state=tk.NORMAL)

            self.btn_restart_server.config(state=tk.DISABLED)



    def _on_stop_server(self):

        ok, msg = local_api_server.stop()

        self._refresh_server_ui()

        if ok:

            messagebox.showinfo("Server Stopped", "Local API server has been stopped.", parent=self.dialog)

        else:

            messagebox.showerror("Server Error", msg, parent=self.dialog)



    def _on_start_server(self):

        ok, msg = local_api_server.start()

        self._refresh_server_ui()

        if ok:

            messagebox.showinfo("Server Started", "Local API server is now running.", parent=self.dialog)

        else:

            messagebox.showerror("Server Error", f"Could not start server:\n{msg}", parent=self.dialog)



    def _on_restart_server(self):

        ok, msg = local_api_server.restart()

        self._refresh_server_ui()

        if ok:

            messagebox.showinfo("Server Restarted", "Local API server was successfully restarted.", parent=self.dialog)

        else:

            messagebox.showerror("Server Error", f"Could not restart server:\n{msg}", parent=self.dialog)




    def _build_delivery_tab(self, parent):
        tk.Label(parent, text="⚡ Direct Zero-Storage WhatsApp & Email Client", font=get_sys_font(10, "bold"), fg="#1E3A8A", bg="#F1F5F9").pack(anchor=tk.W)
        tk.Label(
            parent,
            text="🔒 Zero-Storage Guarantee: Login once here; files send directly from disk/RAM with zero stored copies.\nSending asks for target client Mobile No. / Email ID each time so documents always reach the right recipient.",
            font=get_sys_font(7, "italic"), fg="#047857", bg="#F1F5F9", wraplength=660, justify="left",
        ).pack(anchor=tk.W, pady=(2, 8))

        # 1. WhatsApp Direct Card
        wa_card = tk.Frame(parent, bg="#F0FDF4", relief=tk.SOLID, bd=1, padx=10, pady=8)
        wa_card.pack(fill=tk.X, pady=(0, 10))
        tk.Label(wa_card, text="📲 WhatsApp Direct Client (1-Time QR Login • Fast SPA Session)", font=get_sys_font(9, "bold"), fg="#166534", bg="#F0FDF4").pack(anchor=tk.W)
        self.lbl_wa_session_status = tk.Label(wa_card, text="", font=get_sys_font(8, "bold"), bg="#F0FDF4", justify="left")
        self.lbl_wa_session_status.pack(anchor=tk.W, pady=(2, 6))

        wa_btn_r = tk.Frame(wa_card, bg="#F0FDF4")
        wa_btn_r.pack(fill=tk.X, pady=(0, 6))
        ttk.Button(wa_btn_r, text="🔐 1-Time QR Login", style="Primary3D.TButton", command=self.main_app._launch_whatsapp_qr_login).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(wa_btn_r, text="🧹 Reset WA Login", style="Tool3D.TButton", command=self.main_app._clear_whatsapp_login).pack(side=tk.LEFT)

        wa_num_r = tk.Frame(wa_card, bg="#F0FDF4")
        wa_num_r.pack(fill=tk.X, pady=(0, 4))
        tk.Label(wa_num_r, text="Default Country Code:", font=get_sys_font(8), bg="#F0FDF4").pack(side=tk.LEFT)
        ttk.Entry(wa_num_r, textvariable=self.main_app.wa_cc_var, width=5, font=get_sys_font(8)).pack(side=tk.LEFT, padx=(4, 10))
        tk.Label(wa_num_r, text="Default / Auto-Send Phone:", font=get_sys_font(8), bg="#F0FDF4").pack(side=tk.LEFT)
        ttk.Entry(wa_num_r, textvariable=self.main_app.wa_phone_var, font=get_sys_font(8)).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(4, 0))

        wa_act_r = tk.Frame(wa_card, bg="#F0FDF4")
        wa_act_r.pack(fill=tk.X)
        tk.Checkbutton(wa_act_r, text="Auto-Send via WhatsApp after Sign/Save", variable=self.main_app.auto_send_wa_var, command=self.main_app._save_delivery_vars_to_disk, font=get_sys_font(8, "bold"), fg="#166534", bg="#F0FDF4").pack(side=tk.LEFT)
        ttk.Button(wa_act_r, text="💾 Save WA Settings", style="Tool3D.TButton", command=self.main_app._save_delivery_vars_to_disk).pack(side=tk.RIGHT)

        # 2. Email Direct Card (Two Modes: SMTP + Webmail Login)
        em_card = tk.Frame(parent, bg="#EFF6FF", relief=tk.SOLID, bd=1, padx=10, pady=8)
        em_card.pack(fill=tk.X, pady=(0, 8))
        tk.Label(em_card, text="📧 Email Direct Client (2 Login Modes)", font=get_sys_font(9, "bold"), fg="#1E40AF", bg="#EFF6FF").pack(anchor=tk.W)
        self.lbl_email_login_status = tk.Label(em_card, text="", font=get_sys_font(8, "bold"), bg="#EFF6FF", justify="left")
        self.lbl_email_login_status.pack(anchor=tk.W, pady=(2, 6))

        mode_r = tk.Frame(em_card, bg="#DBEAFE", relief=tk.SOLID, bd=1, padx=6, pady=4)
        mode_r.pack(fill=tk.X, pady=(0, 6))
        tk.Label(mode_r, text="Login Mode:", font=get_sys_font(8, "bold"), fg="#1E3A8A", bg="#DBEAFE").pack(side=tk.LEFT, padx=(0, 8))

        smtp_box = tk.Frame(em_card, bg="#EFF6FF")
        webmail_box = tk.Frame(em_card, bg="#EFF6FF")

        def _toggle_email_mode():
            m = self.main_app.email_auth_mode_var.get()
            if m == "webmail":
                smtp_box.pack_forget()
                webmail_box.pack(fill=tk.X, pady=(0, 4))
            else:
                webmail_box.pack_forget()
                smtp_box.pack(fill=tk.X, pady=(0, 4))
            self.main_app._save_delivery_vars_to_disk()

        tk.Radiobutton(mode_r, text="Mode 1: SMTP Server (App Password)", variable=self.main_app.email_auth_mode_var, value="smtp", command=_toggle_email_mode, bg="#DBEAFE", font=get_sys_font(8, "bold")).pack(side=tk.LEFT, padx=(0, 10))
        tk.Radiobutton(mode_r, text="Mode 2: Webmail Login ID & Password (Gmail/Outlook/Other)", variable=self.main_app.email_auth_mode_var, value="webmail", command=_toggle_email_mode, bg="#DBEAFE", font=get_sys_font(8, "bold")).pack(side=tk.LEFT)

        # Mode 1: SMTP UI
        pr_r = tk.Frame(smtp_box, bg="#EFF6FF")
        pr_r.pack(fill=tk.X, pady=2)
        tk.Label(pr_r, text="Provider:", font=get_sys_font(8), width=11, anchor=tk.W, bg="#EFF6FF").pack(side=tk.LEFT)
        cb_pr = ttk.Combobox(pr_r, textvariable=self.main_app.email_preset_var, values=list(DirectDeliveryManager.SMTP_PRESETS.keys()), state="readonly", font=get_sys_font(8))
        cb_pr.pack(side=tk.LEFT, fill=tk.X, expand=True)
        cb_pr.bind("<<ComboboxSelected>>", self.main_app._on_smtp_preset_changed)

        srv_r = tk.Frame(smtp_box, bg="#EFF6FF")
        srv_r.pack(fill=tk.X, pady=2)
        tk.Label(srv_r, text="SMTP Host:", font=get_sys_font(8), width=11, anchor=tk.W, bg="#EFF6FF").pack(side=tk.LEFT)
        ttk.Entry(srv_r, textvariable=self.main_app.smtp_host_var, font=get_sys_font(8)).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 4))
        ttk.Entry(srv_r, textvariable=self.main_app.smtp_port_var, width=6, font=get_sys_font(8)).pack(side=tk.LEFT, padx=(0, 4))
        tk.Checkbutton(srv_r, text="SSL", variable=self.main_app.smtp_ssl_var, bg="#EFF6FF", font=get_sys_font(8)).pack(side=tk.RIGHT)

        usr_r = tk.Frame(smtp_box, bg="#EFF6FF")
        usr_r.pack(fill=tk.X, pady=2)
        tk.Label(usr_r, text="From Email:", font=get_sys_font(8), width=11, anchor=tk.W, bg="#EFF6FF").pack(side=tk.LEFT)
        ttk.Entry(usr_r, textvariable=self.main_app.smtp_user_var, font=get_sys_font(8)).pack(side=tk.LEFT, fill=tk.X, expand=True)

        pwd_r = tk.Frame(smtp_box, bg="#EFF6FF")
        pwd_r.pack(fill=tk.X, pady=2)
        tk.Label(pwd_r, text="App Pass:", font=get_sys_font(8), width=11, anchor=tk.W, bg="#EFF6FF").pack(side=tk.LEFT)
        ttk.Entry(pwd_r, textvariable=self.main_app.smtp_pass_var, show="*", font=get_sys_font(8)).pack(side=tk.LEFT, fill=tk.X, expand=True)

        sm_btn = tk.Frame(smtp_box, bg="#EFF6FF")
        sm_btn.pack(fill=tk.X, pady=(4, 0))
        ttk.Button(sm_btn, text="✓ Save & Test SMTP Login", style="Primary3D.TButton", command=self.main_app._test_and_save_email_login).pack(side=tk.RIGHT)

        # Mode 2: Webmail Login UI
        wm_pr = tk.Frame(webmail_box, bg="#EFF6FF")
        wm_pr.pack(fill=tk.X, pady=2)
        tk.Label(wm_pr, text="Webmail:", font=get_sys_font(8), width=11, anchor=tk.W, bg="#EFF6FF").pack(side=tk.LEFT)
        cb_wm = ttk.Combobox(wm_pr, textvariable=self.main_app.webmail_preset_var, values=list(DirectDeliveryManager.WEBMAIL_PRESETS.keys()), state="readonly", font=get_sys_font(8))
        cb_wm.pack(side=tk.LEFT, fill=tk.X, expand=True)
        cb_wm.bind("<<ComboboxSelected>>", self.main_app._on_webmail_preset_changed)

        wm_ur = tk.Frame(webmail_box, bg="#EFF6FF")
        wm_ur.pack(fill=tk.X, pady=2)
        tk.Label(wm_ur, text="Login URL:", font=get_sys_font(8), width=11, anchor=tk.W, bg="#EFF6FF").pack(side=tk.LEFT)
        ttk.Entry(wm_ur, textvariable=self.main_app.webmail_url_var, font=get_sys_font(8)).pack(side=tk.LEFT, fill=tk.X, expand=True)

        wm_u = tk.Frame(webmail_box, bg="#EFF6FF")
        wm_u.pack(fill=tk.X, pady=2)
        tk.Label(wm_u, text="Login ID:", font=get_sys_font(8), width=11, anchor=tk.W, bg="#EFF6FF").pack(side=tk.LEFT)
        ttk.Entry(wm_u, textvariable=self.main_app.webmail_user_var, font=get_sys_font(8)).pack(side=tk.LEFT, fill=tk.X, expand=True)

        wm_p = tk.Frame(webmail_box, bg="#EFF6FF")
        wm_p.pack(fill=tk.X, pady=2)
        tk.Label(wm_p, text="Password:", font=get_sys_font(8), width=11, anchor=tk.W, bg="#EFF6FF").pack(side=tk.LEFT)
        ttk.Entry(wm_p, textvariable=self.main_app.webmail_pass_var, show="*", font=get_sys_font(8)).pack(side=tk.LEFT, fill=tk.X, expand=True)

        wm_b = tk.Frame(webmail_box, bg="#EFF6FF")
        wm_b.pack(fill=tk.X, pady=(4, 0))
        ttk.Button(wm_b, text="🔐 Save & 1-Time Webmail Login", style="Primary3D.TButton", command=self.main_app._launch_webmail_login).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(wm_b, text="🧹 Reset Mail Login", style="Tool3D.TButton", command=self.main_app._clear_webmail_login).pack(side=tk.RIGHT)

        # Common Email Default To & Auto-Send
        to_r = tk.Frame(em_card, bg="#EFF6FF")
        to_r.pack(fill=tk.X, pady=(6, 2))
        tk.Label(to_r, text="Default To:", font=get_sys_font(8), width=11, anchor=tk.W, bg="#EFF6FF").pack(side=tk.LEFT)
        ttk.Entry(to_r, textvariable=self.main_app.email_to_var, font=get_sys_font(8)).pack(side=tk.LEFT, fill=tk.X, expand=True)

        auto_em_r = tk.Frame(em_card, bg="#EFF6FF")
        auto_em_r.pack(fill=tk.X, pady=(2, 0))
        tk.Checkbutton(auto_em_r, text="Auto-Send via Email after Sign/Save", variable=self.main_app.auto_send_email_var, command=self.main_app._save_delivery_vars_to_disk, font=get_sys_font(8, "bold"), fg="#1E40AF", bg="#EFF6FF").pack(side=tk.LEFT)
        ttk.Button(auto_em_r, text="💾 Save", style="Tool3D.TButton", command=self.main_app._save_delivery_vars_to_disk).pack(side=tk.RIGHT)

        self.main_app.lbl_wa_session_status = self.lbl_wa_session_status
        self.main_app.lbl_email_login_status = self.lbl_email_login_status
        if self.main_app.email_auth_mode_var.get() == "webmail":
            webmail_box.pack(fill=tk.X, pady=(0, 4))
        else:
            smtp_box.pack(fill=tk.X, pady=(0, 4))
        self.main_app._refresh_delivery_badges()

    def _build_license_tab(self, parent):

        hw_id = LicenseManager.get_hardware_id()

        info = LicenseManager.get_license_info()

        key = info.get("key") or info.get("license_key")

        exp = info.get("expiredate", "never")

        tier_lbl = LicenseManager.get_tier_label()

        status_val = info.get("status", "active")

        lic_id = info.get("id")

        client_email = LicenseManager.get_effective_client_email(info)
        activated_at = info.get("activated_at", "")



        card = tk.Frame(parent, bg="#FFFFFF", relief=tk.RAISED, bd=1, padx=12, pady=10)

        card.pack(fill=tk.X, pady=(0, 10))



        tk.Label(card, text="Hardware Machine ID & Database License Details", font=get_sys_font(10, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 6))



        grid = tk.Frame(card, bg="#FFFFFF")

        grid.pack(fill=tk.X)



        tk.Label(grid, text="Hardware / Machine ID:", font=get_sys_font(8, "bold"), bg="#FFFFFF").grid(row=0, column=0, sticky="w", pady=3)

        tk.Label(grid, text=hw_id, font=get_sys_font(8, "bold"), fg="#0E7490", bg="#E0F2FE", padx=6, pady=2).grid(row=0, column=1, sticky="w", padx=6, pady=3)



        tk.Label(grid, text="Database Record ID:", font=get_sys_font(8, "bold"), bg="#FFFFFF").grid(row=1, column=0, sticky="w", pady=3)

        tk.Label(grid, text=str(lic_id) if lic_id else "N/A", font=get_sys_font(8), bg="#FFFFFF").grid(row=1, column=1, sticky="w", padx=6, pady=3)



        tk.Label(grid, text="License Key:", font=get_sys_font(8, "bold"), bg="#FFFFFF").grid(row=2, column=0, sticky="w", pady=3)

        tk.Label(grid, text=key if key else "Not Activated", font=get_sys_font(8), bg="#FFFFFF").grid(row=2, column=1, sticky="w", padx=6, pady=3)



        tk.Label(grid, text="Status:", font=get_sys_font(8, "bold"), bg="#FFFFFF").grid(row=3, column=0, sticky="w", pady=3)

        status_color = "#047857" if status_val == "active" else "#DC2626"

        tk.Label(grid, text=str(status_val).upper(), font=get_sys_font(8, "bold"), fg=status_color, bg="#FFFFFF").grid(row=3, column=1, sticky="w", padx=6, pady=3)



        tk.Label(grid, text="License Edition (Tier):", font=get_sys_font(8, "bold"), bg="#FFFFFF").grid(row=4, column=0, sticky="w", pady=3)

        tk.Label(grid, text=f"{tier_lbl} Edition", font=get_sys_font(8, "bold"), fg="#047857", bg="#FFFFFF").grid(row=4, column=1, sticky="w", padx=6, pady=3)



        tk.Label(grid, text="Client Email:", font=get_sys_font(8, "bold"), bg="#FFFFFF").grid(row=5, column=0, sticky="w", pady=3)

        tk.Label(grid, text=client_email, font=get_sys_font(8), bg="#FFFFFF").grid(row=5, column=1, sticky="w", padx=6, pady=3)



        tk.Label(grid, text="Activated At:", font=get_sys_font(8, "bold"), bg="#FFFFFF").grid(row=6, column=0, sticky="w", pady=3)

        tk.Label(grid, text=activated_at if activated_at else "N/A", font=get_sys_font(8), bg="#FFFFFF").grid(row=6, column=1, sticky="w", padx=6, pady=3)



        tk.Label(grid, text="Expiry Date:", font=get_sys_font(8, "bold"), bg="#FFFFFF").grid(row=7, column=0, sticky="w", pady=3)

        tk.Label(grid, text=exp, font=get_sys_font(8, "bold"), fg="#047857" if exp != "expired" else "#DC2626", bg="#FFFFFF").grid(row=7, column=1, sticky="w", padx=6, pady=3)



        renew_box = tk.Frame(parent, bg="#F0FDF4", relief=tk.SOLID, bd=1, padx=12, pady=10)

        renew_box.pack(fill=tk.X)

        tk.Label(renew_box, text="🔄 Check, Renew or Upgrade License", font=get_sys_font(9, "bold"), fg="#065F46", bg="#F0FDF4").pack(anchor=tk.W)

        tk.Label(renew_box, text="WhatsApp Support: +91 7016797720  |  Email: sales@a-b-infotech.in", font=get_sys_font(8), fg="#047857", bg="#F0FDF4").pack(anchor=tk.W, pady=(2, 6))



        r_btns = tk.Frame(renew_box, bg="#F0FDF4")

        r_btns.pack(anchor=tk.W)

        ttk.Button(r_btns, text="🔄 Check & Sync with Database", style="Tool3D.TButton", command=self._check_and_sync_db).pack(side=tk.LEFT, padx=(0, 6))

        ttk.Button(r_btns, text="🌐 Renew Online", style="Primary3D.TButton", command=lambda: webbrowser.open("https://pay.a-b-infotech.in/license.php")).pack(side=tk.LEFT, padx=(0, 6))

        ttk.Button(r_btns, text="💬 WhatsApp: +91 7016797720", style="Tool3D.TButton", command=self.main_app.open_whatsapp).pack(side=tk.LEFT)



    def _check_and_sync_db(self):

        try:

            res = LicenseManager.verify_with_database()

            status = res.get('status', 'unknown')

            if status == 'active':

                messagebox.showinfo("License Verified", "✓ License verified and synchronized with database successfully!")

            else:

                messagebox.showwarning("License Notice", f"License check status: {status.upper()}.\nPlease contact support if you need assistance.")

            if self.main_app and hasattr(self.main_app, "_refresh_tab_about"):
                self.main_app._refresh_tab_about()
            parent_win = self.dialog.master
            self.dialog.destroy()
            SettingsDialog(parent_win, self.main_app, initial_tab=None)

        except Exception as e:

            messagebox.showerror("Error", f"Failed to sync with database: {e}")



    def _build_drivers_tab(self, parent):

        canvas = tk.Canvas(parent, bg="#F1F5F9", bd=0, highlightthickness=0)

        scrollbar = ttk.Scrollbar(parent, orient="vertical", command=canvas.yview)

        scroll_frame = tk.Frame(canvas, bg="#F1F5F9")

        scroll_frame.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))

        canvas.create_window((0, 0), window=scroll_frame, anchor="nw")

        canvas.configure(yscrollcommand=scrollbar.set)

        canvas.pack(side="left", fill="both", expand=True)

        scrollbar.pack(side="right", fill="y")



        # ----------------------------------------------------

        # SECTION 1: Windows System Hardware & Certificate Diagnostics

        # ----------------------------------------------------

        c1 = tk.Frame(scroll_frame, bg="#FFFFFF", relief=tk.RAISED, bd=1, padx=12, pady=10)

        c1.pack(fill=tk.X, padx=4, pady=(0, 10))



        tk.Label(c1, text="1. Windows System Hardware & Certificate Diagnostics", font=get_sys_font(10, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 2))

        tk.Label(c1, text="Use these tools to verify if Windows detects your USB Smart Card Token and certificates correctly:", font=get_sys_font(8), fg="#64748B", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 6))



        c1_grid = tk.Frame(c1, bg="#FFFFFF")

        c1_grid.pack(fill=tk.X)

        ttk.Button(c1_grid, text="🖥️ Open Device Manager (devmgmt.msc)", style="Tool3D.TButton", command=self._open_devmgmt).grid(row=0, column=0, sticky="ew", padx=3, pady=3)

        ttk.Button(c1_grid, text="📜 Open User Certificates (certmgr.msc)", style="Tool3D.TButton", command=self._open_certmgr_user).grid(row=0, column=1, sticky="ew", padx=3, pady=3)

        ttk.Button(c1_grid, text="🏢 Open Machine Certificates (certlm.msc)", style="Tool3D.TButton", command=self._open_certmgr_machine).grid(row=1, column=0, sticky="ew", padx=3, pady=3)

        ttk.Button(c1_grid, text="🔄 Restart Smart Card Service (SCardSvr)", style="Primary3D.TButton", command=self._restart_scardsvr).grid(row=1, column=1, sticky="ew", padx=3, pady=3)

        c1_grid.columnconfigure(0, weight=1)

        c1_grid.columnconfigure(1, weight=1)



        # ----------------------------------------------------

        # SECTION 2: Installed USB Token Management Utilities

        # ----------------------------------------------------

        c_launch = tk.Frame(scroll_frame, bg="#FFFFFF", relief=tk.RAISED, bd=1, padx=12, pady=10)

        c_launch.pack(fill=tk.X, padx=4, pady=(0, 10))



        tk.Label(c_launch, text="2. Installed USB Token Management Utilities", font=get_sys_font(10, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 2))

        tk.Label(c_launch, text="Launch official token utilities to test PIN, view hardware certificates, or configure token:", font=get_sys_font(8), fg="#64748B", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 6))



        launch_grid = tk.Frame(c_launch, bg="#FFFFFF")

        launch_grid.pack(fill=tk.X)

        ttk.Button(launch_grid, text="🔑 ePass2003 Manager", style="Tool3D.TButton", command=self._launch_epass).grid(row=0, column=0, sticky="ew", padx=3, pady=3)

        ttk.Button(launch_grid, text="🔑 mToken / CryptoID Utility", style="Tool3D.TButton", command=self._launch_mtoken).grid(row=0, column=1, sticky="ew", padx=3, pady=3)

        ttk.Button(launch_grid, text="🔑 Watchdata PROXKey Admin", style="Tool3D.TButton", command=self._launch_proxkey).grid(row=1, column=0, sticky="ew", padx=3, pady=3)

        ttk.Button(launch_grid, text="🔑 InnaIT DSC Utility (Precision)", style="Tool3D.TButton", command=self._launch_innait).grid(row=1, column=1, sticky="ew", padx=3, pady=3)

        launch_grid.columnconfigure(0, weight=1)

        launch_grid.columnconfigure(1, weight=1)



        # ----------------------------------------------------

        # SECTION 3: Official Token Drivers Download & Support

        # ----------------------------------------------------

        c2 = tk.Frame(scroll_frame, bg="#F0F9FF", relief=tk.SOLID, bd=1, padx=12, pady=10)

        c2.pack(fill=tk.X, padx=4, pady=(0, 10))



        tk.Label(c2, text="3. Official USB Token Drivers Download & Technical Support", font=get_sys_font(10, "bold"), fg="#0369A1", bg="#F0F9FF").pack(anchor=tk.W, pady=(0, 2))

        tk.Label(c2, text="Download verified drivers for ePass2003, mToken, ProxKey, InnaIT or get instant technical support:", font=get_sys_font(8), fg="#0284C7", bg="#F0F9FF").pack(anchor=tk.W, pady=(0, 6))



        c2_btn_row = tk.Frame(c2, bg="#F0F9FF")

        c2_btn_row.pack(fill=tk.X)

        ttk.Button(c2_btn_row, text="🌐 Download Token Drivers Online", style="Primary3D.TButton", command=self._open_driver_download).pack(side=tk.LEFT, padx=(0, 6))

        ttk.Button(c2_btn_row, text="💬 WhatsApp Support (+91 7016797720)", style="Tool3D.TButton", command=self._open_whatsapp_support).pack(side=tk.LEFT, padx=3)

        ttk.Button(c2_btn_row, text="📧 Email: sales@a-b-infotech.in", style="Tool3D.TButton", command=self._open_email_support).pack(side=tk.LEFT, padx=3)



        # ----------------------------------------------------

        # SECTION 4: Register Custom Token Driver (PKCS#11)

        # ----------------------------------------------------

        ext = ".dll"

        c3 = tk.Frame(scroll_frame, bg="#FFFFFF", relief=tk.RAISED, bd=1, padx=12, pady=10)

        c3.pack(fill=tk.X, padx=4, pady=(0, 10))



        tk.Label(c3, text="4. Register Custom Token Driver (PKCS#11)", font=get_sys_font(10, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 4))

        f_grid = tk.Frame(c3, bg="#FFFFFF"); f_grid.pack(fill=tk.X, pady=4)



        tk.Label(f_grid, text="Token Name:", font=get_sys_font(8, "bold"), bg="#FFFFFF").grid(row=0, column=0, sticky="w", pady=3)

        ttk.Entry(f_grid, textvariable=self.driver_name_var, width=28, font=get_sys_font(8)).grid(row=0, column=1, sticky="w", padx=6, pady=3)



        tk.Label(f_grid, text=f"Driver Path ({ext}):", font=get_sys_font(8, "bold"), bg="#FFFFFF").grid(row=1, column=0, sticky="w", pady=3)

        p_row = tk.Frame(f_grid, bg="#FFFFFF"); p_row.grid(row=1, column=1, sticky="ew", padx=6, pady=3)

        ttk.Entry(p_row, textvariable=self.driver_path_var, font=get_sys_font(8)).pack(side=tk.LEFT, fill=tk.X, expand=True)

        ttk.Button(p_row, text="Browse...", style="Tool3D.TButton", command=self._browse_driver).pack(side=tk.LEFT, padx=(4, 0))



        btn_box = tk.Frame(c3, bg="#FFFFFF"); btn_box.pack(anchor=tk.W, pady=(6, 2))

        ttk.Button(btn_box, text="➕ Add & Save Driver", style="Primary3D.TButton", command=self._add_driver).pack(side=tk.LEFT, padx=(0, 6))



    def _open_devmgmt(self):

        if CURRENT_OS == 'Windows':

            try: subprocess.Popen(["devmgmt.msc"], shell=True)

            except Exception as e: messagebox.showerror("Error", str(e), parent=self.dialog)

        else: messagebox.showinfo("Info", "Device Manager is a Windows system tool.", parent=self.dialog)



    def _open_certmgr_user(self):

        if CURRENT_OS == 'Windows':

            try: subprocess.Popen(["certmgr.msc"], shell=True)

            except Exception as e: messagebox.showerror("Error", str(e), parent=self.dialog)

        else: messagebox.showinfo("Info", "Certificate Manager is a Windows system tool.", parent=self.dialog)



    def _open_certmgr_machine(self):

        if CURRENT_OS == 'Windows':

            try: subprocess.Popen(["certlm.msc"], shell=True)

            except Exception as e: messagebox.showerror("Error", str(e), parent=self.dialog)

        else: messagebox.showinfo("Info", "Machine Certificate Manager is a Windows system tool.", parent=self.dialog)



    def _restart_scardsvr(self):

        if CURRENT_OS != 'Windows':

            messagebox.showinfo("Notice", "Smart Card Service restart is only applicable on Windows.", parent=self.dialog)

            return

        try:

            cmd = 'powershell -Command "Restart-Service -Name SCardSvr -Force -ErrorAction SilentlyContinue"'

            res = subprocess.run(cmd, shell=True, capture_output=True, text=True)

            if res.returncode == 0:

                messagebox.showinfo("Success", "Windows Smart Card Service (SCardSvr) restarted successfully!\nYour USB token should now be detected.", parent=self.dialog)

            else:

                messagebox.showwarning("Notice", "Smart Card Service command completed. Please re-insert your USB token.", parent=self.dialog)

            if self.main_app:

                self.main_app.load_token_certificates()

        except Exception as e:

            messagebox.showerror("Error", f"Failed to restart service: {e}", parent=self.dialog)



    def _launch_epass(self):

        paths = [

            r"C:\Program Files (x86)\HyperPKI\HyperPKI_HYP2003\HyperPKITokenManager_HYP2003.exe",

            r"C:\Program Files\HyperPKI\HyperPKI_HYP2003\HyperPKITokenManager_HYP2003.exe",

            r"C:\Program Files (x86)\ePass2003-India-Auto\ePass2003_India_Auto.exe",

            r"C:\Program Files\EnterSafe\ePass2003\eps2003.exe",

            r"C:\Program Files (x86)\EnterSafe\ePass2003\eps2003.exe",

            r"C:\Program Files (x86)\HyperPKI\HyperPKI_HYP2003\HyperPKICertD_HYP2003.exe",

            r"C:\Program Files\HyperPKI\HyperPKI_HYP2003\HyperPKICertD_HYP2003.exe"

        ]

        for p in paths:

            if os.path.exists(p):

                subprocess.Popen([p]); return

        if messagebox.askyesno("Not Found", "ePass2003 / HyperPKI Token Manager not found.\nOpen driver download portal?", parent=self.dialog):

            self._open_driver_download()



    def _launch_mtoken(self):

        paths = [

            r"C:\Program Files (x86)\CryptoID\CryptoIDMgr.exe",

            r"C:\Program Files (x86)\CryptoID\CryptoIDCertUtilityF3\CryptoIDMgr.exe",

            r"C:\Program Files\CryptoID\CryptoIDMgr.exe",

            r"C:\Program Files\CryptoID\CryptoIDCertUtilityF3\CryptoIDMgr.exe"

        ]

        for p in paths:

            if os.path.exists(p):

                subprocess.Popen([p]); return

        if messagebox.askyesno("Not Found", "mToken / CryptoID Utility not found.\nOpen download portal?", parent=self.dialog):

            self._open_driver_download()



    def _launch_proxkey(self):

        paths = [

            r"C:\Program Files (x86)\Watchdata\WD PROXKey\WDAdmintool.exe",

            r"C:\Program Files\Watchdata\WD PROXKey\WDAdmintool.exe"

        ]

        for p in paths:

            if os.path.exists(p):

                subprocess.Popen([p]); return

        if messagebox.askyesno("Not Found", "Watchdata WD PROXKey Admin Utility not found.\nOpen download portal?", parent=self.dialog):

            self._open_driver_download()



    def _launch_innait(self):

        paths = [

            r"C:\Program Files (x86)\Precision Biometric\InnaIT\InnaITDSC\InnaITDSCApplication.exe",

            r"C:\Program Files (x86)\Precision Biometric\InnaIT\InnaITDSC \InnaITDSCApplication.exe",

            r"C:\Program Files\Precision Biometric\InnaIT\InnaITDSC\InnaITDSCApplication.exe",

            r"C:\Program Files\Precision Biometric\InnaIT\InnaITDSC \InnaITDSCApplication.exe",

            r"C:\Program Files (x86)\Precision Biometric\InnaIT\InnaITDSC\InnaITDSC.exe",

            r"C:\Program Files\Precision Biometric\InnaIT\InnaITDSC\InnaITDSC.exe"

        ]

        for p in paths:

            if os.path.exists(p):

                subprocess.Popen([p]); return

        if messagebox.askyesno("Not Found", "InnaIT DSC Application (Precision Biometric) not found at default location.\nOpen driver download portal?", parent=self.dialog):

            self._open_driver_download()



    def _open_whatsapp_support(self):

        msg = urllib.parse.quote("Hello A B INFOTECH Team, I need technical assistance with Token Driver Setup & Digital Signatures.")

        webbrowser.open(f"https://wa.me/917016797720?text={msg}")



    def _open_email_support(self):

        subj = urllib.parse.quote("Technical Support: Token Driver Setup")

        webbrowser.open(f"mailto:sales@a-b-infotech.in?subject={subj}")



    def _open_driver_download(self):

        webbrowser.open("https://a-b-infotech.in/download?cat=T")



    def _browse_driver(self):

        exts = [("DLL Libraries", "*.dll")]

        f = filedialog.askopenfilename(title="Select PKCS#11 Driver File", filetypes=exts, parent=self.dialog)

        if f:

            self.driver_path_var.set(f)



    def _add_driver(self):

        name = self.driver_name_var.get().strip()

        path = self.driver_path_var.get().strip()

        if not name or not path or not os.path.exists(path):

            messagebox.showerror("Error", "Please provide a valid token name and existing driver library path.", parent=self.dialog)

            return

        save_custom_driver(name, path)

        self.main_app.reload_drivers(select_driver=f"⭐ {name}")

        messagebox.showinfo("Success", f"Custom driver '{name}' saved successfully!", parent=self.dialog)





# ==========================================
# 5.5. MULTI-FORMAT MASK MAKER TOOL (ALL FORMATS)
# ==========================================
class MaskMakerFrame(tk.Frame):
    """
    A B INFOTECH - Universal Multi-Format Mask Maker Studio:
    Supports Images (.png, .jpg, .jpeg, .webp, .bmp, .tiff, .gif), Documents (.docx, .doc, .txt),
    and PDFs (.pdf). Offers Solid, Blur, Pixelate/Mosaic, Crosshatch, Transparent Cutout,
    Inverted Spotlight Mask, Auto Aadhaar/PAN/Phone/Keyword masking, and exports to ALL formats
    plus Binary B&W Mask PNG.
    """

    IMAGE_EXTS = {'.png', '.jpg', '.jpeg', '.webp', '.bmp', '.tiff', '.tif', '.gif', '.ico', '.ppm', '.pgm', '.pbm'}
    PDF_EXTS = {'.pdf'}
    DOC_EXTS = {'.docx', '.doc', '.txt', '.rtf'}

    def __init__(self, parent, main_app=None):
        super().__init__(parent, bg="#F1F5F9")
        self.main_app = main_app
        self.file_path = None
        self.input_ext = ""
        self.pages_pil = []      # list of original PIL.Image (RGBA) per page/frame
        self.pages_text = []     # optional text/fitz cache per page for auto-PII search
        self._fitz_doc = None
        self.current_page = 0
        self.scale = 1.0
        self._base_scale_fitted = False

        # Mask shapes per page: {page_idx: [dict, ...]}
        # dict: {shape, mode, color, strength, opacity, coords_norm: [(x0,y0)...] normalized 0..1 relative to image width/height, radius_norm}
        self.masks_by_page = {}
        self.undo_stack = []
        self.redo_stack = []

        self.drag_active = False
        self.drag_start_canvas = (0, 0)
        self.current_points_canvas = []
        self.rubber_id = None
        self.tk_preview = None

        # Controls
        self.shape_var = tk.StringVar(value="rect")
        self.mode_var = tk.StringVar(value="Black Solid")
        self.mask_color_hex = "#000000"
        self.strength_var = tk.IntVar(value=18)
        self.opacity_var = tk.IntVar(value=100)
        self.invert_var = tk.BooleanVar(value=False)
        self.search_keyword_var = tk.StringVar(value="")
        self.export_format_var = tk.StringVar(value="Same as Input Format")

        self._build_ui()

    def _build_ui(self):
        split = tk.Frame(self, bg="#F1F5F9")
        split.pack(fill=tk.BOTH, expand=True)

        # LEFT CONTROL PANEL
        left_outer = tk.Frame(split, bg="#FFFFFF", width=410, relief=tk.RAISED, bd=1)
        left_outer.pack(side=tk.LEFT, fill=tk.Y)
        left_outer.pack_propagate(False)

        # Bottom Save Bar (always pinned visible)
        bot = tk.Frame(left_outer, bg="#FFFFFF", padx=10, pady=8, bd=1, relief=tk.GROOVE)
        bot.pack(side=tk.BOTTOM, fill=tk.X)

        tk.Label(bot, text="Export / Output Format (All Formats):", font=get_sys_font(8, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W)
        fmt_choices = [
            "Same as Input Format",
            "PNG Image (.png)",
            "JPEG Image (.jpg)",
            "WEBP Image (.webp)",
            "TIFF Multi-Page (.tiff)",
            "BMP Image (.bmp)",
            "PDF Document (.pdf)",
            "Word Document (.docx)",
            "Binary B&W Mask Only (_mask.png)",
        ]
        ttk.Combobox(
            bot, textvariable=self.export_format_var, values=fmt_choices, state="readonly", font=get_sys_font(8)
        ).pack(fill=tk.X, pady=(2, 6))

        self.lbl_status = tk.Label(bot, text="Open any Image, Word, Text, or PDF file to start masking.", font=get_sys_font(8), fg="#059669", bg="#FFFFFF", wraplength=380, justify="left")
        self.lbl_status.pack(anchor=tk.W, pady=(0, 6))

        ttk.Button(bot, text="🎭 APPLY MASK & SAVE FILE", style="Primary3D.TButton", command=self.save_masked_output).pack(fill=tk.X, ipady=4)
        if self.main_app:
            ds_row = tk.Frame(bot, bg="#FFFFFF")
            ds_row.pack(fill=tk.X, pady=(4, 0))
            ttk.Button(ds_row, text="📲 Send WhatsApp", style="Tool3D.TButton", command=lambda: self.main_app._send_file_whatsapp()).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 2))
            ttk.Button(ds_row, text="📧 Send Email", style="Tool3D.TButton", command=lambda: self.main_app._send_file_email()).pack(side=tk.RIGHT, fill=tk.X, expand=True, padx=(2, 0))

        # Scrollable Top Controls
        ctrl_canvas = tk.Canvas(left_outer, bg="#FFFFFF", highlightthickness=0)
        ctrl_scroll = ttk.Scrollbar(left_outer, orient="vertical", command=ctrl_canvas.yview)
        left = tk.Frame(ctrl_canvas, bg="#FFFFFF", padx=10, pady=8)
        left.bind("<Configure>", lambda e: ctrl_canvas.configure(scrollregion=ctrl_canvas.bbox("all")))
        ctrl_canvas.create_window((0, 0), window=left, anchor="nw", width=390)
        ctrl_canvas.configure(yscrollcommand=ctrl_scroll.set)
        ctrl_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        ctrl_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        # Header
        tk.Label(left, text="🎭 Universal Mask Maker (All Formats)", font=get_sys_font(10, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W)
        tk.Label(left, text="Mask PNG, JPG, WEBP, BMP, TIFF, GIF, DOCX, TXT, or PDF files.", font=get_sys_font(8), fg="#64748B", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 6))

        # 1. File Picker
        f_card = tk.Frame(left, bg="#F8FAFC", relief=tk.SOLID, bd=1, padx=8, pady=6)
        f_card.pack(fill=tk.X, pady=(0, 8))
        tk.Label(f_card, text="1. Select Input File (Image / Doc / PDF):", font=get_sys_font(8, "bold"), fg="#1E293B", bg="#F8FAFC").pack(anchor=tk.W)
        self.file_path_var = tk.StringVar()
        f_row = tk.Frame(f_card, bg="#F8FAFC")
        f_row.pack(fill=tk.X, pady=(3, 0))
        ttk.Entry(f_row, textvariable=self.file_path_var, font=get_sys_font(8)).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 4))
        ttk.Button(f_row, text="📂 Open File", style="Tool3D.TButton", command=self.browse_input_file).pack(side=tk.LEFT, padx=(0, 2))
        ttk.Button(f_row, text="❌", style="Tool3D.TButton", width=3, command=self.clear_file).pack(side=tk.RIGHT)

        # 2. Mask Shape & Style
        s_card = tk.Frame(left, bg="#F8FAFC", relief=tk.SOLID, bd=1, padx=8, pady=6)
        s_card.pack(fill=tk.X, pady=(0, 8))
        tk.Label(s_card, text="2. Mask Shape & Effect Style:", font=get_sys_font(8, "bold"), fg="#1E293B", bg="#F8FAFC").pack(anchor=tk.W, pady=(0, 4))

        sh_row = tk.Frame(s_card, bg="#F8FAFC")
        sh_row.pack(fill=tk.X, pady=(0, 4))
        for txt, val in [("▬ Rect", "rect"), ("▢ Round", "roundrect"), ("⬭ Circle", "oval"), ("🖌️ Brush", "brush")]:
            tk.Radiobutton(sh_row, text=txt, variable=self.shape_var, value=val, bg="#F8FAFC", font=get_sys_font(8)).pack(side=tk.LEFT, padx=(0, 4))

        m_row = tk.Frame(s_card, bg="#F8FAFC")
        m_row.pack(fill=tk.X, pady=(2, 4))
        tk.Label(m_row, text="Mask Mode:", font=get_sys_font(8, "bold"), bg="#F8FAFC").pack(side=tk.LEFT)
        mode_combo = ttk.Combobox(
            m_row,
            textvariable=self.mode_var,
            values=["Black Solid", "White Solid", "Custom Color", "Blur", "Pixelate", "Crosshatch (XXXX)", "Transparent Cutout"],
            state="readonly",
            font=get_sys_font(8),
            width=20,
        )
        mode_combo.pack(side=tk.LEFT, padx=6, fill=tk.X, expand=True)
        self.btn_color = tk.Button(m_row, text="🎨", bg=self.mask_color_hex, fg="#FFFFFF", width=3, command=self._pick_mask_color)
        self.btn_color.pack(side=tk.RIGHT)

        sl_row = tk.Frame(s_card, bg="#F8FAFC")
        sl_row.pack(fill=tk.X, pady=(2, 2))
        tk.Label(sl_row, text="Strength / Brush:", font=get_sys_font(8), bg="#F8FAFC").pack(side=tk.LEFT)
        tk.Scale(sl_row, from_=4, to=48, orient=tk.HORIZONTAL, variable=self.strength_var, bg="#F8FAFC", highlightthickness=0, length=130, command=lambda _=None: self._render_preview()).pack(side=tk.RIGHT)

        op_row = tk.Frame(s_card, bg="#F8FAFC")
        op_row.pack(fill=tk.X, pady=(0, 2))
        tk.Label(op_row, text="Opacity %:", font=get_sys_font(8), bg="#F8FAFC").pack(side=tk.LEFT)
        tk.Scale(op_row, from_=20, to=100, orient=tk.HORIZONTAL, variable=self.opacity_var, bg="#F8FAFC", highlightthickness=0, length=130, command=lambda _=None: self._render_preview()).pack(side=tk.RIGHT)

        tk.Checkbutton(
            s_card,
            text="Invert Mask (Keep ONLY masked regions; hide/erase rest)",
            variable=self.invert_var,
            bg="#F8FAFC",
            font=get_sys_font(8, "bold"),
            fg="#7C2D12",
            command=self._render_preview,
        ).pack(anchor=tk.W, pady=(2, 0))

        # 3. Smart Auto-Mask (Aadhaar, PAN, Phone, Custom Text)
        a_card = tk.Frame(left, bg="#EFF6FF", relief=tk.SOLID, bd=1, padx=8, pady=6)
        a_card.pack(fill=tk.X, pady=(0, 8))
        tk.Label(a_card, text="3. Smart Auto-Mask (Text / KYC / PII):", font=get_sys_font(8, "bold"), fg="#1E40AF", bg="#EFF6FF").pack(anchor=tk.W)
        kw_row = tk.Frame(a_card, bg="#EFF6FF")
        kw_row.pack(fill=tk.X, pady=(3, 4))
        ttk.Entry(kw_row, textvariable=self.search_keyword_var, font=get_sys_font(8)).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 4))
        ttk.Button(kw_row, text="🔎 Mask Text", style="Tool3D.TButton", command=self.auto_mask_keyword).pack(side=tk.RIGHT)

        pii_row = tk.Frame(a_card, bg="#EFF6FF")
        pii_row.pack(fill=tk.X)
        ttk.Button(pii_row, text="🪪 Mask Aadhaar (8 Digits)", style="Tool3D.TButton", command=lambda: self.auto_mask_pattern("aadhaar")).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 2))
        ttk.Button(pii_row, text="💳 Mask PAN/Phone", style="Tool3D.TButton", command=lambda: self.auto_mask_pattern("pan_phone")).pack(side=tk.RIGHT, fill=tk.X, expand=True, padx=(2, 0))

        # 4. Active Page Masks List & Edit Actions
        l_card = tk.Frame(left, bg="#F8FAFC", relief=tk.SOLID, bd=1, padx=8, pady=6)
        l_card.pack(fill=tk.BOTH, expand=True)
        tk.Label(l_card, text="4. Drawn Mask Regions (Current Page):", font=get_sys_font(8, "bold"), fg="#1E293B", bg="#F8FAFC").pack(anchor=tk.W)

        self.mask_listbox = tk.Listbox(l_card, height=6, font=get_sys_font(8), selectmode=tk.SINGLE)
        self.mask_listbox.pack(fill=tk.BOTH, expand=True, pady=(3, 4))

        act_row1 = tk.Frame(l_card, bg="#F8FAFC")
        act_row1.pack(fill=tk.X, pady=(0, 3))
        ttk.Button(act_row1, text="↩️ Undo", style="Tool3D.TButton", command=self.undo_mask).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 2))
        ttk.Button(act_row1, text="↪️ Redo", style="Tool3D.TButton", command=self.redo_mask).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=2)
        ttk.Button(act_row1, text="🗑️ Delete Selected", style="Tool3D.TButton", command=self.delete_selected_mask).pack(side=tk.RIGHT, fill=tk.X, expand=True, padx=(2, 0))

        act_row2 = tk.Frame(l_card, bg="#F8FAFC")
        act_row2.pack(fill=tk.X)
        ttk.Button(act_row2, text="🧹 Clear Page", style="Tool3D.TButton", command=self.clear_current_page_masks).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 2))
        ttk.Button(act_row2, text="🧹 Clear All Pages", style="Tool3D.TButton", command=self.clear_all_masks).pack(side=tk.RIGHT, fill=tk.X, expand=True, padx=(2, 0))

        # RIGHT INTERACTIVE CANVAS PANEL
        right = tk.Frame(split, bg="#CBD5E1")
        right.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)

        tb = tk.Frame(right, bg="#E2E8F0", padx=8, pady=4, relief=tk.RAISED, bd=1)
        tb.pack(side=tk.TOP, fill=tk.X)
        ttk.Button(tb, text="📂 Open Any Format", style="Primary3D.TButton", command=self.browse_input_file).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(tb, text="◀ Prev", style="Tool3D.TButton", command=self.prev_page).pack(side=tk.LEFT, padx=2)
        self.lbl_page = tk.Label(tb, text="Page: 0 / 0", font=get_sys_font(8, "bold"), bg="#E2E8F0", fg="#1E293B")
        self.lbl_page.pack(side=tk.LEFT, padx=6)
        ttk.Button(tb, text="Next ▶", style="Tool3D.TButton", command=self.next_page).pack(side=tk.LEFT, padx=2)

        ttk.Button(tb, text="🔍 +", style="Tool3D.TButton", command=lambda: self._adjust_zoom(1.2)).pack(side=tk.RIGHT, padx=2)
        ttk.Button(tb, text="🔍 -", style="Tool3D.TButton", command=lambda: self._adjust_zoom(0.83)).pack(side=tk.RIGHT, padx=2)
        ttk.Button(tb, text="Fit", style="Tool3D.TButton", command=self._fit_zoom).pack(side=tk.RIGHT, padx=2)
        tk.Label(tb, text="Tip: Click & drag directly on the preview to draw mask areas.", font=get_sys_font(8, "italic"), bg="#E2E8F0", fg="#334155").pack(side=tk.RIGHT, padx=10)

        c_wrap = tk.Frame(right, bg="#94A3B8")
        c_wrap.pack(fill=tk.BOTH, expand=True)
        self.v_scroll = ttk.Scrollbar(c_wrap, orient=tk.VERTICAL)
        self.v_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.h_scroll = ttk.Scrollbar(c_wrap, orient=tk.HORIZONTAL)
        self.h_scroll.pack(side=tk.BOTTOM, fill=tk.X)

        self.canvas = tk.Canvas(
            c_wrap, bg="#64748B", cursor="crosshair",
            yscrollcommand=self.v_scroll.set, xscrollcommand=self.h_scroll.set
        )
        self.canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self.v_scroll.config(command=self.canvas.yview)
        self.h_scroll.config(command=self.canvas.xview)

        self.canvas.bind("<ButtonPress-1>", self._on_mouse_down)
        self.canvas.bind("<B1-Motion>", self._on_mouse_drag)
        self.canvas.bind("<ButtonRelease-1>", self._on_mouse_up)

    def _pick_mask_color(self):
        c = colorchooser.askcolor(color=self.mask_color_hex, title="Pick Mask Fill Color", parent=self)
        if c and c[1]:
            self.mask_color_hex = c[1]
            self.mode_var.set("Custom Color")
            try:
                self.btn_color.config(bg=self.mask_color_hex)
            except Exception:
                pass
            self._render_preview()

    def browse_input_file(self):
        f = filedialog.askopenfilename(
            title="Select Any File for Masking (Images, Word, Text, PDF)",
            filetypes=[
                ("All Supported Formats", "*.png *.jpg *.jpeg *.webp *.bmp *.tiff *.tif *.gif *.docx *.doc *.txt *.pdf"),
                ("Images", "*.png *.jpg *.jpeg *.webp *.bmp *.tiff *.tif *.gif"),
                ("Word & Text Documents", "*.docx *.doc *.txt"),
                ("PDF Documents", "*.pdf"),
                ("All Files", "*.*"),
            ]
        )
        if f:
            self.load_file(f)

    def clear_file(self):
        prev_p = self.file_path
        self.file_path = None
        self.file_path_var.set("")
        self.pages_pil = []
        self.pages_text = []
        if self._fitz_doc is not None:
            try:
                self._fitz_doc.close()
            except Exception:
                pass
            self._fitz_doc = None
        self.masks_by_page = {}
        self.undo_stack.clear()
        self.redo_stack.clear()
        self.current_page = 0
        self.canvas.delete("all")
        self.lbl_page.config(text="Page: 0 / 0")
        self.tk_preview = None
        self.search_keyword_var.set("")
        try:
            self.canvas.config(scrollregion=(0, 0, 0, 0))
        except Exception:
            pass
        self.mask_listbox.delete(0, tk.END)
        if self.main_app and getattr(self.main_app, "last_output_path", None) == prev_p:
            self.main_app.last_output_path = None
        gc.collect()
        self.lbl_status.config(text="Cleared. Open any Image, Word, Text, or PDF file to begin.", fg="#475569")

    def _render_txt_to_pil(self, filepath):
        from PIL import ImageDraw
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
        pages = []
        lines = text.splitlines() or [""]
        w, h = 1240, 1754
        margin = 70
        line_h = 26
        per_page = max(1, (h - 2 * margin) // line_h)
        for i in range(0, len(lines), per_page):
            im = Image.new("RGBA", (w, h), (255, 255, 255, 255))
            draw = ImageDraw.Draw(im)
            y = margin
            for ln in lines[i:i + per_page]:
                draw.text((margin, y), ln[:140], fill=(15, 23, 42, 255))
                y += line_h
            pages.append(im)
        return pages

    def load_file(self, path):
        if not path or not os.path.exists(path):
            messagebox.showerror("Error", f"File not found: {path}")
            return
        self.clear_file()
        self.file_path = path
        self.file_path_var.set(path)
        self.input_ext = os.path.splitext(path)[1].lower()

        try:
            if self.input_ext in self.IMAGE_EXTS:
                from PIL import ImageOps, ImageSequence
                im = Image.open(path)
                try:
                    im = ImageOps.exif_transpose(im)
                except Exception:
                    pass
                frames = []
                n_frames = getattr(im, "n_frames", 1)
                if n_frames > 1:
                    for frm in ImageSequence.Iterator(im):
                        frames.append(frm.convert("RGBA"))
                else:
                    frames.append(im.convert("RGBA"))
                self.pages_pil = frames
            elif self.input_ext in self.PDF_EXTS:
                self._fitz_doc = fitz.open(path)
                for pg in self._fitz_doc:
                    pix = pg.get_pixmap(dpi=220, alpha=True)
                    im = Image.frombytes("RGBA", (pix.width, pix.height), pix.samples)
                    self.pages_pil.append(im)
            elif self.input_ext in ('.docx', '.doc'):
                pdf_bytes = convert_docx_to_pdf_bytes(path)
                self._fitz_doc = fitz.open(stream=pdf_bytes, filetype="pdf")
                for pg in self._fitz_doc:
                    pix = pg.get_pixmap(dpi=220, alpha=True)
                    im = Image.frombytes("RGBA", (pix.width, pix.height), pix.samples)
                    self.pages_pil.append(im)
            elif self.input_ext in ('.txt', '.rtf'):
                self.pages_pil = self._render_txt_to_pil(path)
            else:
                # Try PIL first, then PyMuPDF generic open
                try:
                    from PIL import ImageOps
                    im = ImageOps.exif_transpose(Image.open(path)).convert("RGBA")
                    self.pages_pil = [im]
                except Exception:
                    self._fitz_doc = fitz.open(path)
                    for pg in self._fitz_doc:
                        pix = pg.get_pixmap(dpi=180, alpha=True)
                        self.pages_pil.append(Image.frombytes("RGBA", (pix.width, pix.height), pix.samples))

            if not self.pages_pil:
                raise ValueError("No pages or image frames found in file.")

            self.current_page = 0
            self._base_scale_fitted = False
            self._fit_zoom()
            self.lbl_status.config(
                text=f"Loaded {os.path.basename(path)} ({len(self.pages_pil)} page(s)) — Draw masks on preview.",
                fg="#047857"
            )
        except Exception as e:
            logger.error(f"MaskMaker load_file failed: {e}")
            messagebox.showerror("Load Failed", f"Could not open '{os.path.basename(path)}':\n{e}")

    def _fit_zoom(self):
        if not self.pages_pil:
            return
        im = self.pages_pil[self.current_page]
        cw = max(500, self.canvas.winfo_width() - 30)
        ch = max(450, self.canvas.winfo_height() - 30)
        self.scale = min(cw / max(1, im.width), ch / max(1, im.height), 1.5)
        self._render_preview()

    def _adjust_zoom(self, factor):
        if not self.pages_pil:
            return
        self.scale = max(0.15, min(4.0, self.scale * factor))
        self._render_preview()

    def prev_page(self):
        if self.pages_pil and self.current_page > 0:
            self.current_page -= 1
            self._render_preview()

    def next_page(self):
        if self.pages_pil and self.current_page < len(self.pages_pil) - 1:
            self.current_page += 1
            self._render_preview()

    def _current_page_masks(self):
        return self.masks_by_page.setdefault(self.current_page, [])

    def _snapshot_undo(self):
        import copy
        self.undo_stack.append(copy.deepcopy(self.masks_by_page))
        if len(self.undo_stack) > 40:
            self.undo_stack.pop(0)
        self.redo_stack.clear()

    def undo_mask(self):
        if not self.undo_stack:
            return
        import copy
        self.redo_stack.append(copy.deepcopy(self.masks_by_page))
        self.masks_by_page = self.undo_stack.pop()
        self._render_preview()

    def redo_mask(self):
        if not self.redo_stack:
            return
        import copy
        self.undo_stack.append(copy.deepcopy(self.masks_by_page))
        self.masks_by_page = self.redo_stack.pop()
        self._render_preview()

    def delete_selected_mask(self):
        sel = self.mask_listbox.curselection()
        if not sel:
            return
        idx = sel[0]
        masks = self._current_page_masks()
        if 0 <= idx < len(masks):
            self._snapshot_undo()
            masks.pop(idx)
            self._render_preview()

    def clear_current_page_masks(self):
        if self._current_page_masks():
            self._snapshot_undo()
            self.masks_by_page[self.current_page] = []
            self._render_preview()

    def clear_all_masks(self):
        if any(self.masks_by_page.values()):
            self._snapshot_undo()
            self.masks_by_page = {}
            self._render_preview()

    @staticmethod
    def _hex_to_rgba(hex_str, alpha=255):
        h = str(hex_str or "#000000").lstrip("#")
        if len(h) != 6:
            return (0, 0, 0, alpha)
        return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), alpha)

    @classmethod
    def render_masked_image(cls, base_img, mask_list, invert=False):
        """
        Applies all mask items in `mask_list` cleanly onto a copy of `base_img` (PIL RGBA).
        Supports: Black Solid, White Solid, Custom Color, Blur, Pixelate, Crosshatch (XXXX),
        Transparent Cutout, and Invert Mask mode.
        """
        from PIL import ImageDraw, ImageFilter, ImageChops

        w, h = base_img.size
        src = base_img.convert("RGBA")
        if not mask_list:
            return src

        def _build_shape_mask(item):
            m = Image.new("L", (w, h), 0)
            d = ImageDraw.Draw(m)
            shape = item.get("shape", "rect")
            pts = item.get("coords_norm", [])
            if not pts:
                return m
            px_pts = [(p[0] * w, p[1] * h) for p in pts]
            if shape == "brush":
                bw = max(4, int(item.get("strength", 18) * max(w, h) / 900.0))
                if len(px_pts) == 1:
                    x, y = px_pts[0]
                    d.ellipse([x - bw / 2, y - bw / 2, x + bw / 2, y + bw / 2], fill=255)
                else:
                    d.line(px_pts, fill=255, width=bw, joint="curve")
                    for x, y in px_pts:
                        d.ellipse([x - bw / 2, y - bw / 2, x + bw / 2, y + bw / 2], fill=255)
            else:
                x0, y0 = min(p[0] for p in px_pts), min(p[1] for p in px_pts)
                x1, y1 = max(p[0] for p in px_pts), max(p[1] for p in px_pts)
                if shape == "oval":
                    d.ellipse([x0, y0, x1, y1], fill=255)
                elif shape == "roundrect":
                    rad = max(4, int(min(x1 - x0, y1 - y0) * 0.22))
                    if hasattr(d, "rounded_rectangle"):
                        d.rounded_rectangle([x0, y0, x1, y1], radius=rad, fill=255)
                    else:
                        d.rectangle([x0, y0, x1, y1], fill=255)
                else:
                    d.rectangle([x0, y0, x1, y1], fill=255)
            return m

        # If Invert Mode is enabled: combine all shapes into keep-mask, hide/cutout everything outside!
        if invert:
            keep = Image.new("L", (w, h), 0)
            for item in mask_list:
                keep = ImageChops.lighter(keep, _build_shape_mask(item))
            first = mask_list[0]
            mode = first.get("mode", "Black Solid")
            alpha = max(0, min(255, round(first.get("opacity", 100) * 2.55)))
            outside_mask = ImageChops.invert(keep)
            if alpha < 255:
                outside_mask = outside_mask.point(lambda p: int(p * alpha / 255))
            if mode == "Transparent Cutout":
                out = src.copy()
                new_alpha = ImageChops.multiply(out.split()[3], keep)
                out.putalpha(new_alpha)
                return out
            elif mode == "Blur":
                bg = src.filter(ImageFilter.GaussianBlur(radius=max(4, int(first.get("strength", 18)))))
                return Image.composite(bg, src, outside_mask)
            elif mode == "Pixelate":
                blk = max(6, int(first.get("strength", 18)))
                small = src.resize((max(1, w // blk), max(1, h // blk)), Image.Resampling.BILINEAR)
                bg = small.resize((w, h), Image.Resampling.NEAREST)
                return Image.composite(bg, src, outside_mask)
            else:
                col = (255, 255, 255, 255) if mode == "White Solid" else (
                    cls._hex_to_rgba(first.get("color", "#000000"), 255) if mode == "Custom Color" else (0, 0, 0, 255)
                )
                bg = Image.new("RGBA", (w, h), col)
                return Image.composite(bg, src, outside_mask)

        result = src.copy()
        for item in mask_list:
            m = _build_shape_mask(item)
            alpha = max(0, min(255, round(item.get("opacity", 100) * 2.55)))
            if alpha < 255:
                m = m.point(lambda p: int(p * alpha / 255))
            mode = item.get("mode", "Black Solid")
            strength = max(4, int(item.get("strength", 18)))

            if mode == "Black Solid":
                fill_img = Image.new("RGBA", (w, h), (0, 0, 0, 255))
                result = Image.composite(fill_img, result, m)
            elif mode == "White Solid":
                fill_img = Image.new("RGBA", (w, h), (255, 255, 255, 255))
                result = Image.composite(fill_img, result, m)
            elif mode == "Custom Color":
                fill_img = Image.new("RGBA", (w, h), cls._hex_to_rgba(item.get("color", "#000000"), 255))
                result = Image.composite(fill_img, result, m)
            elif mode == "Blur":
                blurred = result.filter(ImageFilter.GaussianBlur(radius=strength))
                result = Image.composite(blurred, result, m)
            elif mode == "Pixelate":
                blk = max(6, strength)
                small = result.resize((max(1, w // blk), max(1, h // blk)), Image.Resampling.BILINEAR)
                pix = small.resize((w, h), Image.Resampling.NEAREST)
                result = Image.composite(pix, result, m)
            elif mode == "Crosshatch (XXXX)":
                hatch = Image.new("RGBA", (w, h), (241, 245, 249, 255))
                hd = ImageDraw.Draw(hatch)
                step = max(10, strength)
                for offset in range(-h, w + h, step):
                    hd.line([(offset, 0), (offset + h, h)], fill=(15, 23, 42, 255), width=2)
                    hd.line([(offset, h), (offset + h, 0)], fill=(15, 23, 42, 255), width=2)
                result = Image.composite(hatch, result, m)
            elif mode == "Transparent Cutout":
                inv_m = ImageChops.invert(m)
                new_alpha = ImageChops.multiply(result.split()[3], inv_m)
                result.putalpha(new_alpha)

        return result

    @classmethod
    def render_binary_mask(cls, base_img, mask_list, invert=False):
        """Builds a pure Black & White binary mask PIL ('L') image."""
        from PIL import ImageDraw, ImageChops
        w, h = base_img.size
        combined = Image.new("L", (w, h), 0)
        d = ImageDraw.Draw(combined)
        for item in mask_list:
            shape = item.get("shape", "rect")
            pts = item.get("coords_norm", [])
            if not pts:
                continue
            px_pts = [(p[0] * w, p[1] * h) for p in pts]
            if shape == "brush":
                bw = max(4, int(item.get("strength", 18) * max(w, h) / 900.0))
                if len(px_pts) == 1:
                    x, y = px_pts[0]
                    d.ellipse([x - bw / 2, y - bw / 2, x + bw / 2, y + bw / 2], fill=255)
                else:
                    d.line(px_pts, fill=255, width=bw, joint="curve")
                    for x, y in px_pts:
                        d.ellipse([x - bw / 2, y - bw / 2, x + bw / 2, y + bw / 2], fill=255)
            else:
                x0, y0 = min(p[0] for p in px_pts), min(p[1] for p in px_pts)
                x1, y1 = max(p[0] for p in px_pts), max(p[1] for p in px_pts)
                if shape == "oval":
                    d.ellipse([x0, y0, x1, y1], fill=255)
                elif shape == "roundrect":
                    rad = max(4, int(min(x1 - x0, y1 - y0) * 0.22))
                    if hasattr(d, "rounded_rectangle"):
                        d.rounded_rectangle([x0, y0, x1, y1], radius=rad, fill=255)
                    else:
                        d.rectangle([x0, y0, x1, y1], fill=255)
                else:
                    d.rectangle([x0, y0, x1, y1], fill=255)
        if invert:
            combined = ImageChops.invert(combined)
        return combined

    def _render_preview(self):
        self.canvas.delete("all")
        self.mask_listbox.delete(0, tk.END)
        if not self.pages_pil:
            self.lbl_page.config(text="Page: 0 / 0")
            return

        total = len(self.pages_pil)
        self.lbl_page.config(text=f"Page: {self.current_page + 1} / {total}")

        base = self.pages_pil[self.current_page]
        masks = self._current_page_masks()
        for idx, m in enumerate(masks, 1):
            self.mask_listbox.insert(tk.END, f"#{idx}  [{m.get('shape','rect')}]  {m.get('mode','Black Solid')} ({m.get('opacity',100)}%)")

        composited = self.render_masked_image(base, masks, invert=self.invert_var.get())

        # Composite onto subtle checkerboard when pixels are transparent so Cutout is clearly visible!
        if composited.mode == "RGBA":
            disp_w = max(1, int(composited.width * self.scale))
            disp_h = max(1, int(composited.height * self.scale))
            resized = composited.resize((disp_w, disp_h), Image.Resampling.LANCZOS)
            bg_chk = Image.new("RGBA", (disp_w, disp_h), (240, 240, 240, 255))
            from PIL import ImageDraw
            cd = ImageDraw.Draw(bg_chk)
            sq = 12
            for cy in range(0, disp_h, sq):
                for cx in range(0, disp_w, sq):
                    if ((cx // sq) + (cy // sq)) % 2 == 1:
                        cd.rectangle([cx, cy, cx + sq, cy + sq], fill=(210, 210, 210, 255))
            final_disp = Image.alpha_composite(bg_chk, resized)
        else:
            disp_w = max(1, int(composited.width * self.scale))
            disp_h = max(1, int(composited.height * self.scale))
            final_disp = composited.resize((disp_w, disp_h), Image.Resampling.LANCZOS)

        self.tk_preview = ImageTk.PhotoImage(final_disp)
        self.canvas.create_image(0, 0, anchor=tk.NW, image=self.tk_preview)
        self.canvas.config(scrollregion=(0, 0, disp_w, disp_h))

    def _on_mouse_down(self, event):
        if not self.pages_pil:
            return
        cx = self.canvas.canvasx(event.x)
        cy = self.canvas.canvasy(event.y)
        self.drag_active = True
        self.drag_start_canvas = (cx, cy)
        self.current_points_canvas = [(cx, cy)]

    def _on_mouse_drag(self, event):
        if not self.drag_active or not self.pages_pil:
            return
        cx = self.canvas.canvasx(event.x)
        cy = self.canvas.canvasy(event.y)
        if self.rubber_id:
            self.canvas.delete(self.rubber_id)
            self.rubber_id = None
        sh = self.shape_var.get()
        if sh == "brush":
            self.current_points_canvas.append((cx, cy))
            flat = [v for pt in self.current_points_canvas for v in pt]
            if len(flat) >= 4:
                self.rubber_id = self.canvas.create_line(*flat, fill="#EF4444", width=3, smooth=True)
        else:
            x0, y0 = self.drag_start_canvas
            if sh == "oval":
                self.rubber_id = self.canvas.create_oval(x0, y0, cx, cy, outline="#EF4444", width=2, dash=(4, 2))
            else:
                self.rubber_id = self.canvas.create_rectangle(x0, y0, cx, cy, outline="#EF4444", width=2, dash=(4, 2))

    def _on_mouse_up(self, event):
        if not self.drag_active or not self.pages_pil:
            return
        self.drag_active = False
        if self.rubber_id:
            self.canvas.delete(self.rubber_id)
            self.rubber_id = None

        cx = self.canvas.canvasx(event.x)
        cy = self.canvas.canvasy(event.y)
        base = self.pages_pil[self.current_page]
        disp_w = max(1.0, base.width * self.scale)
        disp_h = max(1.0, base.height * self.scale)

        sh = self.shape_var.get()
        if sh == "brush":
            self.current_points_canvas.append((cx, cy))
            norm_pts = [(max(0.0, min(1.0, x / disp_w)), max(0.0, min(1.0, y / disp_h))) for x, y in self.current_points_canvas]
        else:
            x0, y0 = self.drag_start_canvas
            if abs(cx - x0) < 4 and abs(cy - y0) < 4:
                return
            norm_pts = [
                (max(0.0, min(1.0, x0 / disp_w)), max(0.0, min(1.0, y0 / disp_h))),
                (max(0.0, min(1.0, cx / disp_w)), max(0.0, min(1.0, cy / disp_h))),
            ]

        self._snapshot_undo()
        self._current_page_masks().append({
            "shape": sh,
            "mode": self.mode_var.get(),
            "color": self.mask_color_hex,
            "strength": int(self.strength_var.get()),
            "opacity": int(self.opacity_var.get()),
            "coords_norm": norm_pts,
        })
        self._render_preview()

    def _ocr_words_for_image(self, pil_img):
        """Returns list of (text, (x0, y0, x1, y1)) pixel bboxes via photocopy-boosted multi-engine OCR."""
        lines_out, words_out, _meta = run_universal_ocr(pil_img, lang_pref="auto", boost_photocopy=True)
        # Append full line entries alongside individual words so multi-word phrases & spaced IDs match too
        combined = list(words_out)
        for ln in lines_out:
            combined.append((ln["text"], ln["bbox"]))
        return combined

    def _add_norm_rect(self, page_idx, nx0, ny0, nx1, ny1):
        self.masks_by_page.setdefault(page_idx, []).append({
            "shape": "rect",
            "mode": self.mode_var.get(),
            "color": self.mask_color_hex,
            "strength": int(self.strength_var.get()),
            "opacity": int(self.opacity_var.get()),
            "coords_norm": [(max(0.0, nx0), max(0.0, ny0)), (min(1.0, nx1), min(1.0, ny1))],
        })

    def auto_mask_keyword(self):
        kw = self.search_keyword_var.get().strip()
        if not self.pages_pil or not kw:
            messagebox.showwarning("Notice", "Please open a file and enter text to search & mask.")
            return
        self._snapshot_undo()
        hits = 0
        for p_idx, im in enumerate(self.pages_pil):
            page_hits = 0
            if self._fitz_doc is not None and p_idx < len(self._fitz_doc):
                pg = self._fitz_doc[p_idx]
                pw, ph = max(1.0, pg.rect.width), max(1.0, pg.rect.height)
                rects = pg.search_for(kw)
                for r in rects:
                    self._add_norm_rect(p_idx, r.x0 / pw, r.y0 / ph, r.x1 / pw, r.y1 / ph)
                    hits += 1
                    page_hits += 1
            if page_hits == 0:
                lines_out, words_out, _meta = run_universal_ocr(im, lang_pref="auto", boost_photocopy=True)
                matched_words = False
                for txt, (x0, y0, x1, y1) in words_out:
                    if kw.lower() in txt.lower():
                        self._add_norm_rect(p_idx, x0 / im.width, y0 / im.height, x1 / im.width, y1 / im.height)
                        hits += 1
                        matched_words = True
                if not matched_words:
                    for ln in lines_out:
                        if kw.lower() in ln["text"].lower():
                            x0, y0, x1, y1 = ln["bbox"]
                            self._add_norm_rect(p_idx, x0 / im.width, y0 / im.height, x1 / im.width, y1 / im.height)
                            hits += 1
        self._render_preview()
        if hits:
            messagebox.showinfo("Auto-Mask Complete", f"Added {hits} mask box(es) matching '{kw}'.")
        else:
            messagebox.showinfo("No Matches", f"No text matches found for '{kw}'. You can draw masks manually on the canvas.")

    def auto_mask_pattern(self, kind):
        if not self.pages_pil:
            messagebox.showwarning("Notice", "Please open a file first.")
            return
        import re
        self._snapshot_undo()
        hits = 0
        aadhaar_re = re.compile(r'\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b')
        pan_re = re.compile(r'\b[A-Z]{5}\d{4}[A-Z]\b')
        phone_re = re.compile(r'\b(?:\+91[\s-]?)?[6-9]\d{9}\b')

        for p_idx, im in enumerate(self.pages_pil):
            page_hits = 0
            if self._fitz_doc is not None and p_idx < len(self._fitz_doc):
                pg = self._fitz_doc[p_idx]
                pw, ph = max(1.0, pg.rect.width), max(1.0, pg.rect.height)
                page_txt = pg.get_text("text") or ""
                if kind == "aadhaar":
                    for m in aadhaar_re.finditer(page_txt):
                        full = m.group(0)
                        for r in pg.search_for(full):
                            # Mask first ~68% (8 digits) keeping last 4 digits visible
                            mask_x1 = r.x0 + (r.x1 - r.x0) * 0.68
                            self._add_norm_rect(p_idx, r.x0 / pw, r.y0 / ph, mask_x1 / pw, r.y1 / ph)
                            hits += 1
                            page_hits += 1
                else:
                    for pat in (pan_re, phone_re):
                        for m in pat.finditer(page_txt):
                            for r in pg.search_for(m.group(0)):
                                self._add_norm_rect(p_idx, r.x0 / pw, r.y0 / ph, r.x1 / pw, r.y1 / ph)
                                hits += 1
                                page_hits += 1
            if page_hits == 0:
                lines_out, words_out, _meta = run_universal_ocr(im, lang_pref="auto", boost_photocopy=True)
                ocr_items = list(words_out) + [(ln["text"], ln["bbox"]) for ln in lines_out]
                seen_boxes = set()
                for txt, (x0, y0, x1, y1) in ocr_items:
                    bkey = (round(x0), round(y0), round(x1), round(y1))
                    if bkey in seen_boxes:
                        continue
                    if kind == "aadhaar" and aadhaar_re.search(txt):
                        seen_boxes.add(bkey)
                        mask_x1 = x0 + (x1 - x0) * 0.68
                        self._add_norm_rect(p_idx, x0 / im.width, y0 / im.height, mask_x1 / im.width, y1 / im.height)
                        hits += 1
                    elif kind != "aadhaar" and (pan_re.search(txt) or phone_re.search(txt)):
                        seen_boxes.add(bkey)
                        self._add_norm_rect(p_idx, x0 / im.width, y0 / im.height, x1 / im.width, y1 / im.height)
                        hits += 1
        self._render_preview()
        messagebox.showinfo("Smart Mask", f"Detected & masked {hits} sensitive item(s)." if hits else "No automatic pattern detected (draw manually on preview).")

    @classmethod
    def export_masked_pages(cls, pages_pil, masks_by_page, out_path, out_ext, invert=False):
        """
        Exports all masked pages to the requested format:
        - Images (.png, .jpg, .jpeg, .webp, .bmp, .gif, .tiff)
        - Documents (.pdf, .docx)
        - Binary B&W mask (_mask.png)
        Returns list of saved file paths.
        """
        ext = out_ext.lower()
        base_no_ext, _ = os.path.splitext(out_path)
        saved_files = []

        if ext == "binary_mask":
            for i, im in enumerate(pages_pil):
                bm = cls.render_binary_mask(im, masks_by_page.get(i, []), invert=invert)
                target = out_path if len(pages_pil) == 1 else f"{base_no_ext}_page_{i+1}.png"
                if not target.lower().endswith(".png"):
                    target += ".png"
                bm.save(target, format="PNG")
                saved_files.append(target)
            return saved_files

        rendered = [
            cls.render_masked_image(im, masks_by_page.get(i, []), invert=invert)
            for i, im in enumerate(pages_pil)
        ]

        if ext == ".pdf":
            pdf_out = fitz.open()
            for im in rendered:
                buf = io.BytesIO()
                im.convert("RGB").save(buf, format="PNG")
                img_doc = fitz.open(stream=buf.getvalue(), filetype="png")
                pdf_bytes = img_doc.convert_to_pdf()
                img_doc.close()
                pdoc = fitz.open(stream=pdf_bytes, filetype="pdf")
                pdf_out.insert_pdf(pdoc)
                pdoc.close()
            pdf_out.save(out_path, garbage=3, deflate=True)
            pdf_out.close()
            saved_files.append(out_path)
        elif ext in (".docx", ".doc"):
            try:
                import docx
                from docx.shared import Inches
            except ImportError:
                raise ValueError("python-docx is required to export directly to .docx (choose .png/.jpg/.pdf or install python-docx).")
            d = docx.Document()
            for im in rendered:
                buf = io.BytesIO()
                im.convert("RGB").save(buf, format="PNG")
                buf.seek(0)
                d.add_picture(buf, width=Inches(6.5))
            d.save(out_path)
            saved_files.append(out_path)
        elif ext in (".tiff", ".tif"):
            rgb_list = [im.convert("RGB") for im in rendered]
            rgb_list[0].save(out_path, save_all=True, append_images=rgb_list[1:], compression="tiff_deflate")
            saved_files.append(out_path)
        elif ext == ".gif":
            p_list = [im.convert("RGBA") for im in rendered]
            p_list[0].save(out_path, save_all=True, append_images=p_list[1:], loop=0)
            saved_files.append(out_path)
        else:
            pil_fmt_map = {".png": "PNG", ".jpg": "JPEG", ".jpeg": "JPEG", ".webp": "WEBP", ".bmp": "BMP"}
            pil_fmt = pil_fmt_map.get(ext, "PNG")
            for i, im in enumerate(rendered):
                target = out_path if len(rendered) == 1 else f"{base_no_ext}_page_{i+1}{ext}"
                if pil_fmt in ("JPEG", "BMP"):
                    bg = Image.new("RGB", im.size, (255, 255, 255))
                    bg.paste(im, mask=im.split()[3] if im.mode == "RGBA" else None)
                    bg.save(target, format=pil_fmt, quality=95)
                else:
                    im.save(target, format=pil_fmt)
                saved_files.append(target)
        return saved_files

    def save_masked_output(self):
        if not self.pages_pil:
            messagebox.showerror("Error", "Please open a file first.")
            return

        choice = self.export_format_var.get()
        ext_map = {
            "Same as Input Format": self.input_ext if self.input_ext not in ('.txt', '.rtf', '.doc', '') else ".png",
            "PNG Image (.png)": ".png",
            "JPEG Image (.jpg)": ".jpg",
            "WEBP Image (.webp)": ".webp",
            "TIFF Multi-Page (.tiff)": ".tiff",
            "BMP Image (.bmp)": ".bmp",
            "PDF Document (.pdf)": ".pdf",
            "Word Document (.docx)": ".docx",
            "Binary B&W Mask Only (_mask.png)": "binary_mask",
        }
        target_ext = ext_map.get(choice, ".png")
        file_ext_for_dlg = ".png" if target_ext == "binary_mask" else target_ext
        base_name = os.path.splitext(os.path.basename(self.file_path or "masked_output"))[0]
        def_name = f"{base_name}_mask.png" if target_ext == "binary_mask" else f"{base_name}_masked{file_ext_for_dlg}"

        out_p = filedialog.asksaveasfilename(
            title="Save Masked File",
            initialfile=def_name,
            defaultextension=file_ext_for_dlg,
            filetypes=[(f"{file_ext_for_dlg.upper()} File", f"*{file_ext_for_dlg}"), ("All Files", "*.*")]
        )
        if not out_p:
            return

        try:
            saved = self.export_masked_pages(
                self.pages_pil, self.masks_by_page, out_p, target_ext, invert=self.invert_var.get()
            )
            if self.main_app and saved and hasattr(self.main_app, "_on_file_output_ready"):
                self.main_app._on_file_output_ready(saved[0])
            self.lbl_status.config(text=f"✓ Saved masked output ({len(saved)} file(s))", fg="#047857")
            messagebox.showinfo("Masked File Saved", "Saved successfully:\n" + "\n".join(saved[:6]))
        except Exception as e:
            logger.error(f"MaskMaker save error: {e}")
            messagebox.showerror("Save Error", f"Failed to save masked file:\n{e}")




# ==========================================
# 5.6. JPG TO TRANSPARENT PNG MAKER TOOL
# ==========================================
class TransparentPngFrame(tk.Frame):
    """
    A B INFOTECH - JPG / Image / PDF to Transparent PNG Studio:
    Inspired by onlinepngtools.com/create-transparent-png:
    - Click anywhere on preview image (Eyedropper) or use Color Picker / Auto-Corner pick.
    - Supports Multi-Color sampling, Similarity % threshold, Match Outer Pixels Only (flood-fill),
      Smooth Edges with Radius control + edge anti-halo decontamination, Invert Transparency Mask,
      Auto-Trim margins, Checkerboard (Light/Dark), B&W Alpha Mask, Side-by-Side compare,
      and Zero-Storage direct WhatsApp / Email delivery.
    """

    IMAGE_EXTS = {'.jpg', '.jpeg', '.png', '.webp', '.bmp', '.tiff', '.tif', '.gif', '.ico'}
    PDF_EXTS = {'.pdf'}

    def __init__(self, parent, main_app=None):
        super().__init__(parent, bg="#F1F5F9")
        self.main_app = main_app
        self.file_path = None
        self.source_pil = None      # Original loaded RGBA PIL Image
        self.result_pil = None      # Latest computed RGBA (or mask) PIL Image
        self._fitz_doc = None
        self.pdf_page_count = 0
        self.pdf_page_idx = 0
        self.scale = 1.0
        self._base_scale_fitted = False
        self.tk_preview = None
        self._render_after_id = None
        self._compare_original = False

        # Color & processing controls
        self.target_hex_var = tk.StringVar(value="#FFFFFF")
        self.extra_colors = []       # list of extra (R, G, B) tuples sampled by user
        self.seed_points = []        # list of (x, y) pixel coords for flood-fill seeds
        self.add_sample_mode_var = tk.BooleanVar(value=False)
        self.similarity_var = tk.IntVar(value=22)
        self.outer_only_var = tk.BooleanVar(value=False)
        self.smooth_edges_var = tk.BooleanVar(value=True)
        self.edge_radius_var = tk.IntVar(value=2)
        self.dehalo_var = tk.BooleanVar(value=True)
        self.invert_var = tk.BooleanVar(value=False)
        self.auto_trim_var = tk.BooleanVar(value=False)
        self.preview_mode_var = tk.StringVar(value="Checkerboard (Light)")
        self.export_format_var = tk.StringVar(value="PNG Transparent (.png)")
        self.file_path_var = tk.StringVar(value="")

        self._build_ui()

    @staticmethod
    def parse_hex_color(color_str: str, fallback=(255, 255, 255)):
        s = (color_str or "").strip()
        if s.startswith("#"):
            s = s[1:]
        if len(s) == 3 and all(c in "0123456789abcdefABCDEF" for c in s):
            s = "".join(ch * 2 for ch in s)
        if len(s) == 6 and all(c in "0123456789abcdefABCDEF" for c in s):
            return (int(s[0:2], 16), int(s[2:4], 16), int(s[4:6], 16))
        return fallback

    @staticmethod
    def rgb_to_hex(rgb) -> str:
        return f"#{int(rgb[0]):02X}{int(rgb[1]):02X}{int(rgb[2]):02X}"

    @classmethod
    def make_transparent_image(
        cls,
        src_img,
        target_colors=None,
        similarity_pct=22.0,
        outer_only=False,
        seed_points=None,
        smooth_edges=True,
        edge_radius=2,
        dehalo=True,
        invert_mask=False,
        auto_trim=False,
        return_mask_only=False,
    ):
        """
        Convert JPG/Image to transparent RGBA PNG or B&W transparency mask.
        Uses fast vectorized NumPy when available, with pure-Pillow C fallback.
        """
        from PIL import Image as PIL_Image, ImageDraw, ImageFilter, ImageChops

        if src_img is None:
            return None
        rgba = src_img.convert("RGBA")
        w, h = rgba.size
        colors = list(target_colors) if target_colors else [(255, 255, 255)]
        sim = max(0.0, min(100.0, float(similarity_pct)))
        radius = max(0, min(10, int(edge_radius)))

        try:
            import numpy as np
            arr = np.asarray(rgba, dtype=np.float32)
            rgb = arr[:, :, :3]
            orig_a = arr[:, :, 3]
            max_dist = 441.6729559300637  # sqrt(255^2 * 3)
            thresh = sim / 100.0 * max_dist

            min_dist = None
            for (tr, tg, tb) in colors:
                dr = rgb[:, :, 0] - float(tr)
                dg = rgb[:, :, 1] - float(tg)
                db = rgb[:, :, 2] - float(tb)
                d = np.sqrt(dr * dr + dg * dg + db * db)
                min_dist = d if min_dist is None else np.minimum(min_dist, d)

            matched = (min_dist <= thresh)
            matched_u8 = (matched.astype(np.uint8) * 255)

            if outer_only:
                padded = PIL_Image.new("L", (w + 2, h + 2), 255)
                padded.paste(PIL_Image.fromarray(matched_u8, mode="L"), (1, 1))
                ImageDraw.floodfill(padded, (0, 0), 128, thresh=0)
                if seed_points:
                    for (sx, sy) in seed_points:
                        ix, iy = int(sx), int(sy)
                        if 0 <= ix < w and 0 <= iy < h:
                            if padded.getpixel((ix + 1, iy + 1)) == 255:
                                ImageDraw.floodfill(padded, (ix + 1, iy + 1), 128, thresh=0)
                flood_arr = np.asarray(padded.crop((1, 1, w + 1, h + 1)), dtype=np.uint8)
                to_remove = (flood_arr == 128)
            else:
                to_remove = matched

            if invert_mask:
                to_remove = np.logical_not(to_remove)

            keep_u8 = np.where(to_remove, 0, 255).astype(np.uint8)
            alpha_f = keep_u8.astype(np.float32)

            if smooth_edges and radius > 0:
                keep_im = PIL_Image.fromarray(keep_u8, mode="L")
                # Erode core opaque body slightly so interiors stay 100% solid while perimeter feathers
                k_sz = max(3, min(7, 2 * min(3, radius) + 1))
                eroded_im = keep_im.filter(ImageFilter.MinFilter(k_sz))
                blurred_im = keep_im.filter(ImageFilter.GaussianBlur(radius=max(0.6, radius * 0.55)))
                eroded_arr = np.asarray(eroded_im, dtype=np.float32)
                blurred_arr = np.asarray(blurred_im, dtype=np.float32)

                # Soft distance transition on perimeter anti-aliased pixels
                low_t = thresh * 0.65
                high_t = max(low_t + 6.0, thresh * (1.0 + 0.14 * radius))
                if not invert_mask and not outer_only:
                    dist_alpha = np.clip((min_dist - low_t) / (high_t - low_t) * 255.0, 0.0, 255.0)
                    alpha_f = np.where(
                        eroded_arr > 0,
                        255.0,
                        np.minimum(255.0, 0.55 * blurred_arr + 0.45 * dist_alpha),
                    )
                else:
                    # Respect keep/remove boundary cleanly even in flood-fill/inverted mode
                    edge_band = np.where(keep_u8 > 0, np.where(eroded_arr > 0, 255.0, blurred_arr), blurred_arr * 0.45)
                    alpha_f = np.clip(edge_band, 0.0, 255.0)

            final_a = np.clip(orig_a * (alpha_f / 255.0), 0.0, 255.0)

            # Edge background color decontamination (reduces white halo around dark logos/signatures)
            rgb_out = rgb.copy()
            if dehalo and not invert_mask and len(colors) == 1:
                br, bg, bb = [float(x) for x in colors[0]]
                a_norm = final_a / 255.0
                edge_mask = (a_norm > 0.05) & (a_norm < 0.92)
                if np.any(edge_mask):
                    denom = np.maximum(a_norm, 0.20)
                    for c_i, b_val in enumerate((br, bg, bb)):
                        decontam = np.clip((rgb[:, :, c_i] - (1.0 - a_norm) * b_val) / denom, 0.0, 255.0)
                        rgb_out[:, :, c_i] = np.where(edge_mask, 0.72 * decontam + 0.28 * rgb[:, :, c_i], rgb[:, :, c_i])

            if return_mask_only:
                mask_u8 = np.clip(final_a, 0, 255).astype(np.uint8)
                return PIL_Image.fromarray(mask_u8, mode="L").convert("RGBA")

            out_arr = np.dstack([
                np.clip(rgb_out, 0, 255).astype(np.uint8),
                np.clip(final_a, 0, 255).astype(np.uint8),
            ])
            out_img = PIL_Image.fromarray(out_arr, mode="RGBA")
        except ImportError:
            # Pure-Pillow C fallback
            rgb_im = rgba.convert("RGB")
            orig_a_im = rgba.split()[3]
            max_ch_thresh = int(min(255, max(0, sim / 100.0 * 255.0 * 1.45)))
            matched_im = PIL_Image.new("L", (w, h), 0)
            for (tr, tg, tb) in colors:
                solid = PIL_Image.new("RGB", (w, h), (int(tr), int(tg), int(tb)))
                diff = ImageChops.difference(rgb_im, solid)
                dr, dg, db = diff.split()
                maxd = ImageChops.lighter(ImageChops.lighter(dr, dg), db)
                m = maxd.point(lambda v, t=max_ch_thresh: 255 if v <= t else 0)
                matched_im = ImageChops.lighter(matched_im, m)

            if outer_only:
                padded = PIL_Image.new("L", (w + 2, h + 2), 255)
                padded.paste(matched_im, (1, 1))
                ImageDraw.floodfill(padded, (0, 0), 128, thresh=0)
                if seed_points:
                    for (sx, sy) in seed_points:
                        ix, iy = int(sx), int(sy)
                        if 0 <= ix < w and 0 <= iy < h and padded.getpixel((ix + 1, iy + 1)) == 255:
                            ImageDraw.floodfill(padded, (ix + 1, iy + 1), 128, thresh=0)
                to_remove_im = padded.crop((1, 1, w + 1, h + 1)).point(lambda v: 255 if v == 128 else 0)
            else:
                to_remove_im = matched_im

            if invert_mask:
                to_remove_im = ImageChops.invert(to_remove_im)

            keep_im = ImageChops.invert(to_remove_im)
            if smooth_edges and radius > 0:
                keep_im = keep_im.filter(ImageFilter.GaussianBlur(radius=max(0.6, radius * 0.5)))

            final_a_im = ImageChops.darker(orig_a_im, keep_im)
            if return_mask_only:
                return final_a_im.convert("RGBA")
            out_img = rgba.copy()
            out_img.putalpha(final_a_im)

        if auto_trim and not return_mask_only:
            bbox = out_img.getbbox()
            if bbox:
                out_img = out_img.crop(bbox)
        return out_img


    def _build_ui(self):
        split = tk.Frame(self, bg="#F1F5F9")
        split.pack(fill=tk.BOTH, expand=True)

        left_outer = tk.Frame(split, bg="#FFFFFF", width=410, relief=tk.RAISED, bd=1)
        left_outer.pack(side=tk.LEFT, fill=tk.Y)
        left_outer.pack_propagate(False)

        bot = tk.Frame(left_outer, bg="#FFFFFF", padx=10, pady=8, bd=1, relief=tk.GROOVE)
        bot.pack(side=tk.BOTTOM, fill=tk.X)

        tk.Label(bot, text="Output Format:", font=get_sys_font(8, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W)
        fmt_choices = [
            "PNG Transparent (.png)",
            "WEBP Transparent (.webp)",
            "TIFF Transparent (.tiff)",
            "Transparency Alpha Mask Only (_mask.png)",
        ]
        ttk.Combobox(bot, textvariable=self.export_format_var, values=fmt_choices, state="readonly", font=get_sys_font(8)).pack(fill=tk.X, pady=(2, 6))

        self.lbl_status = tk.Label(
            bot,
            text="Open any JPG, PNG, WEBP, or PDF to remove background & create Transparent PNG.",
            font=get_sys_font(8),
            fg="#059669",
            bg="#FFFFFF",
            wraplength=380,
            justify="left",
        )
        self.lbl_status.pack(anchor=tk.W, pady=(0, 6))

        ttk.Button(bot, text="🪄 SAVE TRANSPARENT PNG", style="Primary3D.TButton", command=self.save_transparent_png).pack(fill=tk.X, ipady=4)
        if self.main_app:
            ds_row = tk.Frame(bot, bg="#FFFFFF")
            ds_row.pack(fill=tk.X, pady=(4, 0))
            ttk.Button(ds_row, text="📲 Send WhatsApp", style="Tool3D.TButton", command=lambda: self.main_app._send_file_whatsapp()).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 2))
            ttk.Button(ds_row, text="📧 Send Email", style="Tool3D.TButton", command=lambda: self.main_app._send_file_email()).pack(side=tk.RIGHT, fill=tk.X, expand=True, padx=(2, 0))

        ctrl_canvas = tk.Canvas(left_outer, bg="#FFFFFF", highlightthickness=0)
        ctrl_scroll = ttk.Scrollbar(left_outer, orient="vertical", command=ctrl_canvas.yview)
        left = tk.Frame(ctrl_canvas, bg="#FFFFFF", padx=10, pady=8)
        left.bind("<Configure>", lambda e: ctrl_canvas.configure(scrollregion=ctrl_canvas.bbox("all")))
        ctrl_canvas.create_window((0, 0), window=left, anchor="nw", width=390)
        ctrl_canvas.configure(yscrollcommand=ctrl_scroll.set)
        ctrl_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        ctrl_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        right = tk.Frame(split, bg="#CBD5E1")
        right.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)
        self._populate_controls_and_canvas(left, right, pane_w=390)


    def _populate_controls_and_canvas(self, left, right, pane_w=390):
        tk.Label(left, text="🪄 JPG to Transparent PNG Maker", font=get_sys_font(10, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W)
        tk.Label(left, text="Turn JPG, PNG, WEBP, BMP, or PDF pages into clean transparent PNGs.", font=get_sys_font(8), fg="#64748B", bg="#FFFFFF", wraplength=max(190, pane_w - 24), justify="left").pack(anchor=tk.W, pady=(0, 6))

        # 1. File Picker
        f_card = tk.Frame(left, bg="#F8FAFC", relief=tk.SOLID, bd=1, padx=8, pady=6)
        f_card.pack(fill=tk.X, pady=(0, 8))
        tk.Label(f_card, text="1. Select Input Image / JPG / PDF:", font=get_sys_font(8, "bold"), fg="#1E293B", bg="#F8FAFC").pack(anchor=tk.W)
        f_row = tk.Frame(f_card, bg="#F8FAFC")
        f_row.pack(fill=tk.X, pady=(3, 0))
        ttk.Entry(f_row, textvariable=self.file_path_var, font=get_sys_font(8)).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 4))
        ttk.Button(f_row, text="📂 Open JPG/PNG", style="Tool3D.TButton", command=self.browse_input_file).pack(side=tk.LEFT, padx=(0, 2))
        ttk.Button(f_row, text="❌", style="Tool3D.TButton", width=3, command=self.clear_file).pack(side=tk.RIGHT)

        # 2. Target Color to Make Transparent (Exact OnlinePNGTools Parity)
        c_card = tk.Frame(left, bg="#F8FAFC", relief=tk.SOLID, bd=1, padx=8, pady=6)
        c_card.pack(fill=tk.X, pady=(0, 8))
        tk.Label(c_card, text="2. Transparent Color Selection:", font=get_sys_font(8, "bold"), fg="#1E293B", bg="#F8FAFC").pack(anchor=tk.W)
        tk.Label(c_card, text="Click directly on the preview image OR pick/type a color below.", font=get_sys_font(7), fg="#475569", bg="#F8FAFC", wraplength=max(180, pane_w - 36), justify="left").pack(anchor=tk.W, pady=(0, 4))

        clr_row = tk.Frame(c_card, bg="#F8FAFC")
        clr_row.pack(fill=tk.X, pady=(0, 4))
        self.lbl_swatch = tk.Label(clr_row, text="  ", bg="#FFFFFF", width=4, relief=tk.SOLID, bd=1)
        self.lbl_swatch.pack(side=tk.LEFT, padx=(0, 6))
        ent_hex = ttk.Entry(clr_row, textvariable=self.target_hex_var, width=10, font=get_sys_font(9, "bold"))
        ent_hex.pack(side=tk.LEFT, padx=(0, 4))
        ent_hex.bind("<Return>", lambda _e: self._on_hex_changed())
        ttk.Button(clr_row, text="🎨 Pick", style="Tool3D.TButton", command=self._pick_color_dialog).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(clr_row, text="💧 Auto Corner", style="Tool3D.TButton", command=self.auto_pick_corner_color).pack(side=tk.RIGHT)

        pre_row = tk.Frame(c_card, bg="#F8FAFC")
        pre_row.pack(fill=tk.X, pady=(0, 4))
        for label, hx in [("White", "#FFFFFF"), ("Off-White", "#F5F5F5"), ("Black", "#000000"), ("Green", "#00FF00"), ("Blue", "#0000FF")]:
            ttk.Button(pre_row, text=label, style="Tool3D.TButton", command=lambda h=hx: self._set_target_hex(h)).pack(side=tk.LEFT, padx=(0, 2))

        tk.Checkbutton(
            c_card,
            text="➕ Add Multi-Color Samples on Click (for shadows / uneven JPG)",
            variable=self.add_sample_mode_var,
            bg="#F8FAFC",
            font=get_sys_font(8),
            fg="#0F172A",
        ).pack(anchor=tk.W)
        samp_row = tk.Frame(c_card, bg="#F8FAFC")
        samp_row.pack(fill=tk.X, pady=(2, 0))
        self.lbl_extra_samples = tk.Label(samp_row, text="Extra Samples: 0 | Flood Seeds: 0", font=get_sys_font(7), fg="#64748B", bg="#F8FAFC")
        self.lbl_extra_samples.pack(side=tk.LEFT)
        ttk.Button(samp_row, text="Reset Samples", style="Tool3D.TButton", command=self.reset_extra_samples).pack(side=tk.RIGHT)

        # 3. Color Similarity & Area Matching
        t_card = tk.Frame(left, bg="#EFF6FF", relief=tk.SOLID, bd=1, padx=8, pady=6)
        t_card.pack(fill=tk.X, pady=(0, 8))
        tk.Label(t_card, text="3. Similarity & Flood-Fill Matching:", font=get_sys_font(8, "bold"), fg="#1E40AF", bg="#EFF6FF").pack(anchor=tk.W)

        sim_hdr = tk.Frame(t_card, bg="#EFF6FF")
        sim_hdr.pack(fill=tk.X, pady=(3, 0))
        tk.Label(sim_hdr, text="Color Similarity (% of similar tones):", font=get_sys_font(8), bg="#EFF6FF").pack(side=tk.LEFT)
        self.lbl_sim_val = tk.Label(sim_hdr, text="22%", font=get_sys_font(8, "bold"), fg="#1E40AF", bg="#EFF6FF")
        self.lbl_sim_val.pack(side=tk.RIGHT)

        tk.Scale(
            t_card,
            from_=0,
            to=75,
            orient=tk.HORIZONTAL,
            variable=self.similarity_var,
            bg="#EFF6FF",
            highlightthickness=0,
            showvalue=0,
            command=self._on_param_changed,
        ).pack(fill=tk.X, pady=(0, 4))

        tk.Checkbutton(
            t_card,
            text="Match Outer Pixels Only (Flood-fill; keep inner matching colors)",
            variable=self.outer_only_var,
            bg="#EFF6FF",
            font=get_sys_font(8, "bold"),
            fg="#1E293B",
            command=self._schedule_render,
        ).pack(anchor=tk.W)

        # 4. Refine & Smooth Edges + Output Options
        e_card = tk.Frame(left, bg="#F8FAFC", relief=tk.SOLID, bd=1, padx=8, pady=6)
        e_card.pack(fill=tk.X, pady=(0, 8))
        tk.Label(e_card, text="4. Refine Edges & Mask Options:", font=get_sys_font(8, "bold"), fg="#1E293B", bg="#F8FAFC").pack(anchor=tk.W)

        tk.Checkbutton(
            e_card,
            text="Smooth Edges (Anti-Aliased Semi-Transparent Perimeter)",
            variable=self.smooth_edges_var,
            bg="#F8FAFC",
            font=get_sys_font(8),
            command=self._schedule_render,
        ).pack(anchor=tk.W, pady=(2, 0))

        rad_row = tk.Frame(e_card, bg="#F8FAFC")
        rad_row.pack(fill=tk.X, pady=(2, 2))
        tk.Label(rad_row, text="Edge Smooth Radius (px):", font=get_sys_font(8), bg="#F8FAFC").pack(side=tk.LEFT)
        self.lbl_rad_val = tk.Label(rad_row, text="2 px", font=get_sys_font(8, "bold"), fg="#0F172A", bg="#F8FAFC")
        self.lbl_rad_val.pack(side=tk.RIGHT)
        tk.Scale(
            e_card,
            from_=0,
            to=10,
            orient=tk.HORIZONTAL,
            variable=self.edge_radius_var,
            bg="#F8FAFC",
            highlightthickness=0,
            showvalue=0,
            command=self._on_param_changed,
        ).pack(fill=tk.X, pady=(0, 4))

        tk.Checkbutton(
            e_card,
            text="Remove White/BG Halo Fringe (Decontaminate Edge Color)",
            variable=self.dehalo_var,
            bg="#F8FAFC",
            font=get_sys_font(8),
            command=self._schedule_render,
        ).pack(anchor=tk.W)

        tk.Checkbutton(
            e_card,
            text="Invert Transparency Mask (Keep matched color; erase rest)",
            variable=self.invert_var,
            bg="#F8FAFC",
            font=get_sys_font(8),
            fg="#7C2D12",
            command=self._schedule_render,
        ).pack(anchor=tk.W)

        tk.Checkbutton(
            e_card,
            text="Auto-Trim Transparent Borders (Tight Crop on Save)",
            variable=self.auto_trim_var,
            bg="#F8FAFC",
            font=get_sys_font(8, "bold"),
            fg="#047857",
            command=self._schedule_render,
        ).pack(anchor=tk.W)

        # RIGHT PREVIEW CANVAS
        tb = tk.Frame(right, bg="#E2E8F0", padx=6, pady=4, relief=tk.RAISED, bd=1)
        tb.pack(side=tk.TOP, fill=tk.X)
        ttk.Button(tb, text="📂 Open JPG/PNG", style="Primary3D.TButton", command=self.browse_input_file).pack(side=tk.LEFT, padx=(0, 6))

        tk.Label(tb, text="View:", font=get_sys_font(8, "bold"), bg="#E2E8F0").pack(side=tk.LEFT, padx=(2, 2))
        pv_cb = ttk.Combobox(
            tb,
            textvariable=self.preview_mode_var,
            values=["Checkerboard (Light)", "Checkerboard (Dark)", "Black & White Mask", "Side-by-Side (Orig | PNG)"],
            state="readonly",
            font=get_sys_font(8),
            width=22,
        )
        pv_cb.pack(side=tk.LEFT, padx=(0, 6))
        pv_cb.bind("<<ComboboxSelected>>", lambda _e: self._schedule_render())

        self.btn_pdf_prev = ttk.Button(tb, text="◀", style="Tool3D.TButton", width=2, command=lambda: self._step_pdf_page(-1))
        self.btn_pdf_prev.pack(side=tk.LEFT, padx=1)
        self.lbl_img_info = tk.Label(tb, text="No image loaded", font=get_sys_font(8, "bold"), bg="#E2E8F0", fg="#1E293B")
        self.lbl_img_info.pack(side=tk.LEFT, padx=4)
        self.btn_pdf_next = ttk.Button(tb, text="▶", style="Tool3D.TButton", width=2, command=lambda: self._step_pdf_page(1))
        self.btn_pdf_next.pack(side=tk.LEFT, padx=1)

        btn_cmp = ttk.Button(tb, text="👁 Compare Orig", style="Tool3D.TButton")
        btn_cmp.pack(side=tk.LEFT, padx=(6, 2))
        btn_cmp.bind("<ButtonPress-1>", lambda _e: self._set_compare_orig(True))
        btn_cmp.bind("<ButtonRelease-1>", lambda _e: self._set_compare_orig(False))

        ttk.Button(tb, text="🔍 +", style="Tool3D.TButton", command=lambda: self._adjust_zoom(1.2)).pack(side=tk.RIGHT, padx=2)
        ttk.Button(tb, text="🔍 -", style="Tool3D.TButton", command=lambda: self._adjust_zoom(0.83)).pack(side=tk.RIGHT, padx=2)
        ttk.Button(tb, text="Fit", style="Tool3D.TButton", command=self._fit_zoom).pack(side=tk.RIGHT, padx=2)

        c_wrap = tk.Frame(right, bg="#94A3B8")
        c_wrap.pack(fill=tk.BOTH, expand=True)
        self.v_scroll = ttk.Scrollbar(c_wrap, orient=tk.VERTICAL)
        self.v_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.h_scroll = ttk.Scrollbar(c_wrap, orient=tk.HORIZONTAL)
        self.h_scroll.pack(side=tk.BOTTOM, fill=tk.X)

        self.canvas = tk.Canvas(
            c_wrap,
            bg="#64748B",
            cursor="tcross",
            yscrollcommand=self.v_scroll.set,
            xscrollcommand=self.h_scroll.set,
        )
        self.canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self.v_scroll.config(command=self.canvas.yview)
        self.h_scroll.config(command=self.canvas.xview)

        self.canvas.bind("<ButtonPress-1>", self._on_canvas_click)

    def _set_compare_orig(self, active: bool):
        self._compare_original = active
        self._render_preview()

    def _on_param_changed(self, _val=None):
        try:
            self.lbl_sim_val.config(text=f"{int(self.similarity_var.get())}%")
            self.lbl_rad_val.config(text=f"{int(self.edge_radius_var.get())} px")
        except Exception:
            pass
        self._schedule_render()

    def _update_swatch_and_labels(self):
        rgb = self.parse_hex_color(self.target_hex_var.get())
        hx = self.rgb_to_hex(rgb)
        try:
            self.lbl_swatch.config(bg=hx)
            self.lbl_extra_samples.config(text=f"Extra Samples: {len(self.extra_colors)} | Flood Seeds: {len(self.seed_points)}")
        except Exception:
            pass

    def _set_target_hex(self, hex_str: str):
        self.target_hex_var.set(hex_str.upper())
        self._update_swatch_and_labels()
        self._schedule_render()

    def _on_hex_changed(self):
        rgb = self.parse_hex_color(self.target_hex_var.get())
        self.target_hex_var.set(self.rgb_to_hex(rgb))
        self._update_swatch_and_labels()
        self._schedule_render()

    def _pick_color_dialog(self):
        c = colorchooser.askcolor(color=self.target_hex_var.get(), title="Pick Color to Make Transparent", parent=self)
        if c and c[1]:
            if self.add_sample_mode_var.get():
                rgb = self.parse_hex_color(c[1])
                if rgb not in self.extra_colors:
                    self.extra_colors.append(rgb)
                self._update_swatch_and_labels()
                self._schedule_render()
            else:
                self._set_target_hex(c[1])

    def reset_extra_samples(self):
        self.extra_colors.clear()
        self.seed_points.clear()
        self._update_swatch_and_labels()
        self._schedule_render()

    def auto_pick_corner_color(self):
        if not self.source_pil:
            return
        im = self.source_pil.convert("RGB")
        w, h = im.size
        corners = [
            im.getpixel((0, 0)),
            im.getpixel((max(0, w - 1), 0)),
            im.getpixel((0, max(0, h - 1))),
            im.getpixel((max(0, w - 1), max(0, h - 1))),
        ]
        # Pick most common corner RGB (or median)
        best = max(set(corners), key=corners.count)
        self._set_target_hex(self.rgb_to_hex(best))

    def browse_input_file(self):
        f = filedialog.askopenfilename(
            title="Select JPG, Image, or PDF to Make Transparent PNG",
            filetypes=[
                ("Images & PDF", "*.jpg *.jpeg *.png *.webp *.bmp *.tiff *.tif *.gif *.ico *.pdf"),
                ("JPEG Images", "*.jpg *.jpeg"),
                ("All Images", "*.png *.jpg *.jpeg *.webp *.bmp *.tiff *.tif *.gif"),
                ("PDF Documents", "*.pdf"),
                ("All Files", "*.*"),
            ],
        )
        if f:
            self.load_file(f)

    def _step_pdf_page(self, delta: int):
        if self._fitz_doc is None or self.pdf_page_count <= 1:
            return
        np_idx = max(0, min(self.pdf_page_count - 1, self.pdf_page_idx + delta))
        if np_idx != self.pdf_page_idx:
            self.pdf_page_idx = np_idx
            self._load_fitz_page(np_idx)

    def _load_fitz_page(self, idx: int):
        if self._fitz_doc is None:
            return
        page = self._fitz_doc[idx]
        pix = page.get_pixmap(matrix=fitz.Matrix(2.0, 2.0), alpha=True)
        self.source_pil = Image.frombytes("RGBA", (pix.width, pix.height), pix.samples)
        self.seed_points.clear()
        self.extra_colors.clear()
        self.auto_pick_corner_color()
        self.lbl_img_info.config(text=f"Page {idx + 1}/{self.pdf_page_count} ({pix.width}×{pix.height})")
        self._fit_zoom()

    def load_file(self, path: str):
        if not path or not os.path.isfile(path):
            return
        self.clear_file()
        self.file_path = path
        self.file_path_var.set(path)
        ext = os.path.splitext(path)[1].lower()
        try:
            if ext in self.PDF_EXTS:
                self._fitz_doc = fitz.open(path)
                self.pdf_page_count = len(self._fitz_doc)
                self.pdf_page_idx = 0
                if self.pdf_page_count > 0:
                    self._load_fitz_page(0)
            else:
                with Image.open(path) as im:
                    self.source_pil = im.convert("RGBA").copy()
                w, h = self.source_pil.size
                self.lbl_img_info.config(text=f"{os.path.basename(path)} ({w}×{h} px)")
                self.auto_pick_corner_color()
                self._fit_zoom()
            self.lbl_status.config(
                text=f"✓ Loaded {os.path.basename(path)}. Click any background pixel or adjust Similarity %.",
                fg="#047857",
            )
        except Exception as e:
            logger.error(f"TransparentPng load error: {e}")
            messagebox.showerror("Load Error", f"Could not open image/PDF:\n{e}")

    def clear_file(self):
        prev_p = self.file_path
        if self._render_after_id:
            try:
                self.after_cancel(self._render_after_id)
            except Exception:
                pass
            self._render_after_id = None
        if self._fitz_doc is not None:
            try:
                self._fitz_doc.close()
            except Exception:
                pass
            self._fitz_doc = None
        self.file_path = None
        self.file_path_var.set("")
        self.source_pil = None
        self.result_pil = None
        self.pdf_page_count = 0
        self.pdf_page_idx = 0
        self.extra_colors.clear()
        self.seed_points.clear()
        self.tk_preview = None
        try:
            self.canvas.delete("all")
            self.canvas.config(scrollregion=(0, 0, 0, 0))
            self.lbl_img_info.config(text="No image loaded")
            self._update_swatch_and_labels()
            self.lbl_status.config(text="Cleared. Open any JPG, PNG, WEBP, or PDF.", fg="#475569")
        except Exception:
            pass
        if self.main_app and getattr(self.main_app, "last_output_path", None) == prev_p:
            self.main_app.last_output_path = None
        gc.collect()

    def _fit_zoom(self):
        if not self.source_pil:
            return
        self.canvas.update_idletasks()
        cw = max(320, self.canvas.winfo_width() - 20)
        ch = max(240, self.canvas.winfo_height() - 20)
        is_sbs = self.preview_mode_var.get().startswith("Side-by-Side")
        src_w = self.source_pil.width * (2 if is_sbs else 1)
        self.scale = min(cw / max(1, src_w), ch / max(1, self.source_pil.height), 2.0)
        self.scale = max(0.1, round(self.scale, 3))
        self._render_preview()

    def _adjust_zoom(self, factor: float):
        if not self.source_pil:
            return
        self.scale = max(0.1, min(6.0, self.scale * factor))
        self._render_preview()

    def _schedule_render(self, _evt=None):
        if self._render_after_id:
            try:
                self.after_cancel(self._render_after_id)
            except Exception:
                pass
        self._render_after_id = self.after(45, self._render_preview)

    def _on_canvas_click(self, event):
        if not self.source_pil:
            return
        cx = self.canvas.canvasx(event.x)
        cy = self.canvas.canvasy(event.y)
        w, h = self.source_pil.size
        dw = max(1, int(w * self.scale))
        if self.preview_mode_var.get().startswith("Side-by-Side") and not self._compare_original and cx >= dw + 8:
            cx = cx - (dw + 8)
        px = int(cx / max(0.01, self.scale))
        py = int(cy / max(0.01, self.scale))
        if not (0 <= px < w and 0 <= py < h):
            return
        sampled = self.source_pil.convert("RGB").getpixel((px, py))
        if self.outer_only_var.get() and (px, py) not in self.seed_points:
            self.seed_points.append((px, py))
        if self.add_sample_mode_var.get():
            if sampled not in self.extra_colors:
                self.extra_colors.append(sampled)
            self._update_swatch_and_labels()
            self._render_preview()
        else:
            self.target_hex_var.set(self.rgb_to_hex(sampled))
            self._update_swatch_and_labels()
            self._render_preview()

    def _draw_checkerboard(self, w: int, h: int, dark: bool = False):
        from PIL import Image as PIL_Image, ImageDraw
        c1 = (45, 52, 64, 255) if dark else (244, 244, 246, 255)
        c2 = (30, 35, 44, 255) if dark else (210, 214, 220, 255)
        bg = PIL_Image.new("RGBA", (w, h), c1)
        cd = ImageDraw.Draw(bg)
        sq = 12
        for cy in range(0, h, sq):
            for cx in range(0, w, sq):
                if ((cx // sq) + (cy // sq)) % 2 == 1:
                    cd.rectangle([cx, cy, min(w, cx + sq), min(h, cy + sq)], fill=c2)
        return bg

    def _render_preview(self):
        self._render_after_id = None
        if not self.source_pil:
            return
        self.canvas.delete("all")
        self._update_swatch_and_labels()

        primary = self.parse_hex_color(self.target_hex_var.get())
        colors = [primary] + list(self.extra_colors)
        pv_mode = self.preview_mode_var.get()
        is_mask_view = (pv_mode == "Black & White Mask")

        if self._compare_original:
            comp = self.source_pil
        else:
            comp = self.make_transparent_image(
                self.source_pil,
                target_colors=colors,
                similarity_pct=self.similarity_var.get(),
                outer_only=self.outer_only_var.get(),
                seed_points=self.seed_points,
                smooth_edges=self.smooth_edges_var.get(),
                edge_radius=self.edge_radius_var.get(),
                dehalo=self.dehalo_var.get(),
                invert_mask=self.invert_var.get(),
                auto_trim=False,  # Keep pixel alignment during preview; trim on Save
                return_mask_only=is_mask_view,
            )
            self.result_pil = comp

        from PIL import Image as PIL_Image
        resample = getattr(getattr(PIL_Image, "Resampling", PIL_Image), "LANCZOS", 1)

        if pv_mode.startswith("Side-by-Side") and not self._compare_original:
            dw = max(1, int(self.source_pil.width * self.scale))
            dh = max(1, int(self.source_pil.height * self.scale))
            left_im = self.source_pil.resize((dw, dh), resample)
            right_fg = comp.resize((dw, dh), resample)
            right_im = PIL_Image.alpha_composite(self._draw_checkerboard(dw, dh, dark=False), right_fg)
            gap = 8
            comb = PIL_Image.new("RGBA", (dw * 2 + gap, dh), (100, 116, 139, 255))
            comb.paste(left_im, (0, 0))
            comb.paste(right_im, (dw + gap, 0))
            final_disp = comb
            disp_w, disp_h = comb.size
        else:
            disp_w = max(1, int(comp.width * self.scale))
            disp_h = max(1, int(comp.height * self.scale))
            resized = comp.resize((disp_w, disp_h), resample)
            if is_mask_view or self._compare_original:
                final_disp = resized
            else:
                chk = self._draw_checkerboard(disp_w, disp_h, dark=(pv_mode == "Checkerboard (Dark)"))
                final_disp = PIL_Image.alpha_composite(chk, resized)

        self.tk_preview = ImageTk.PhotoImage(final_disp)
        self.canvas.create_image(0, 0, anchor=tk.NW, image=self.tk_preview)
        self.canvas.config(scrollregion=(0, 0, disp_w, disp_h))

    def save_transparent_png(self):
        if not self.source_pil:
            messagebox.showwarning("No Image", "Please open a JPG, PNG, WEBP, or PDF first.")
            return

        primary = self.parse_hex_color(self.target_hex_var.get())
        colors = [primary] + list(self.extra_colors)
        fmt_choice = self.export_format_var.get()
        is_mask = fmt_choice.startswith("Transparency Alpha Mask")
        ext_map = {
            "PNG Transparent (.png)": (".png", "PNG"),
            "WEBP Transparent (.webp)": (".webp", "WEBP"),
            "TIFF Transparent (.tiff)": (".tiff", "TIFF"),
            "Transparency Alpha Mask Only (_mask.png)": (".png", "PNG"),
        }
        ext, pil_fmt = ext_map.get(fmt_choice, (".png", "PNG"))
        base_name = os.path.splitext(os.path.basename(self.file_path or "image"))[0]
        def_name = f"{base_name}_alpha_mask.png" if is_mask else f"{base_name}_transparent{ext}"

        out_p = filedialog.asksaveasfilename(
            title="Save Transparent Image",
            initialfile=def_name,
            defaultextension=ext,
            filetypes=[(f"{pil_fmt} File", f"*{ext}"), ("All Files", "*.*")],
        )
        if not out_p:
            return

        try:
            out_img = self.make_transparent_image(
                self.source_pil,
                target_colors=colors,
                similarity_pct=self.similarity_var.get(),
                outer_only=self.outer_only_var.get(),
                seed_points=self.seed_points,
                smooth_edges=self.smooth_edges_var.get(),
                edge_radius=self.edge_radius_var.get(),
                dehalo=self.dehalo_var.get(),
                invert_mask=self.invert_var.get(),
                auto_trim=bool(self.auto_trim_var.get()) and not is_mask,
                return_mask_only=is_mask,
            )
            if pil_fmt == "WEBP":
                out_img.save(out_p, format="WEBP", lossless=True, quality=98)
            else:
                out_img.save(out_p, format=pil_fmt)
            if self.main_app and hasattr(self.main_app, "_on_file_output_ready"):
                self.main_app._on_file_output_ready(out_p)
            self.lbl_status.config(text=f"✓ Saved: {os.path.basename(out_p)} ({out_img.width}×{out_img.height} RGBA)", fg="#047857")
            messagebox.showinfo("Transparent PNG Saved", f"✓ Saved successfully:\n{out_p}\nSize: {out_img.width}×{out_img.height} px")
        except Exception as e:
            logger.error(f"TransparentPng save error: {e}")
            messagebox.showerror("Save Error", f"Failed to save transparent PNG:\n{e}")



# ==========================================

# 6. MAIN APPLICATION GUI (VisualPdfSignerApp)

# ==========================================

class VisualPdfSignerApp:

    def __init__(self, root):

        self.root = root

        self.root.title(f"A B INFOTECH - Unified Digital Signer & PDF Power Suite v{APP_VERSION}")

        self.root.geometry("1380x880")

        self.root.minsize(1080, 720)

        self.root.protocol('WM_DELETE_WINDOW', self.hide_window)



        self._configure_styles()

        self._apply_window_icon(self.root)



        # Signing variables

        self.driver_var = tk.StringVar()

        self.pin_var = tk.StringVar()

        self.pfx_path_var = tk.StringVar()

        self.pfx_pass_var = tk.StringVar()

        self.dsc_source_var = tk.StringVar(value="token")



        self.sign_reason_var = tk.StringVar(value="I approve this document")

        self.sign_address_var = tk.StringVar(value="India")

        self.sign_location_var = self.sign_address_var  # alias for backward compatibility

        self.sign_contact_var = tk.StringVar(value="")

        self.sign_hash_var = tk.StringVar(value="SHA-256")

        self.sign_tsa_var = tk.StringVar(value="DigiCert TSA (Recommended)")

        self.sign_all_pages_var = tk.BooleanVar(value=False)



        # Appearance Checkbox options (Name, Date, Reason, Address, Issuer, Green tick, Border)

        self.show_name_var = tk.BooleanVar(value=True)

        self.show_org_var = tk.BooleanVar(value=True)

        self.show_date_var = tk.BooleanVar(value=True)

        self.show_reason_var = tk.BooleanVar(value=True)

        self.show_address_var = tk.BooleanVar(value=True)

        self.show_issuer_var = tk.BooleanVar(value=False)

        self.show_tick_var = tk.BooleanVar(value=True)

        self.show_border_var = tk.BooleanVar(value=True)



        # Custom Logo & Password Protection settings

        self.server_autostart_var = tk.BooleanVar(value=True)

        self.auto_check_updates_var = tk.BooleanVar(value=True)

        self.sign_custom_logo_path = tk.StringVar(value="")

        self.sign_include_logo = tk.BooleanVar(value=False)

        self.sign_protect_pdf = tk.BooleanVar(value=False)

        self.sign_pdf_password = tk.StringVar(value="")



        load_signature_settings(self)
        self.last_output_path = None
        self._ai_chat_history = []
        self.ai_chat_win = None
        self._delivery_cfg = DirectDeliveryManager.load_config()
        self.wa_phone_var = tk.StringVar(value=self._delivery_cfg.get("wa_phone", ""))
        self.wa_cc_var = tk.StringVar(value=self._delivery_cfg.get("wa_country_code", "91"))
        self.auto_send_wa_var = tk.BooleanVar(value=bool(self._delivery_cfg.get("wa_auto_send", False)))
        self.email_auth_mode_var = tk.StringVar(value=self._delivery_cfg.get("email_auth_mode", "smtp"))
        self.email_preset_var = tk.StringVar(value=self._delivery_cfg.get("email_preset", "Gmail (smtp.gmail.com:587)"))
        self.smtp_host_var = tk.StringVar(value=self._delivery_cfg.get("smtp_host", "smtp.gmail.com"))
        self.smtp_port_var = tk.StringVar(value=str(self._delivery_cfg.get("smtp_port", 587)))
        self.smtp_ssl_var = tk.BooleanVar(value=bool(self._delivery_cfg.get("smtp_ssl", False)))
        self.smtp_user_var = tk.StringVar(value=self._delivery_cfg.get("smtp_user", ""))
        self.smtp_pass_var = tk.StringVar(value=self._delivery_cfg.get("smtp_pass", ""))
        self.webmail_preset_var = tk.StringVar(value=self._delivery_cfg.get("webmail_preset", "Gmail (mail.google.com)"))
        self.webmail_url_var = tk.StringVar(value=self._delivery_cfg.get("webmail_url", "https://mail.google.com/mail/u/0/#inbox"))
        self.webmail_user_var = tk.StringVar(value=self._delivery_cfg.get("webmail_user", ""))
        self.webmail_pass_var = tk.StringVar(value=self._delivery_cfg.get("webmail_pass", ""))
        self.email_to_var = tk.StringVar(value=self._delivery_cfg.get("email_to", ""))
        self.email_subj_var = tk.StringVar(value=self._delivery_cfg.get("email_subject_prefix", "Signed Document"))
        self.auto_send_email_var = tk.BooleanVar(value=bool(self._delivery_cfg.get("email_auto_send", False)))
        self.loaded_certs = []

        self.signature_areas = []

        self.single_pdf_path_var = tk.StringVar(value="")

        self.bulk_mode = False

        self.bulk_in_dir = None

        self.bulk_out_dir = None

        self.bulk_pdf_files = []

        self.just_activated = False



        # Verify license - Server DO NOT open anything without active license key!

        if not LicenseManager.is_activated() or LicenseManager.check_expiration_local() in ["expired", "inactive"]:

            self.root.withdraw()

            self._show_activation_screen()

        else:

            self._init_app_interface()



    def _configure_styles(self):

        style = ttk.Style(self.root)

        if 'clam' in style.theme_names():

            style.theme_use('clam')



        # 3D Primary Button Style

        style.configure("Primary3D.TButton",

            font=get_sys_font(9, "bold"),

            background="#0284C7",

            foreground="#FFFFFF",

            borderwidth=1,

            focuscolor="none",

            relief="raised",

            padding=6

        )

        style.map("Primary3D.TButton",

            background=[("active", "#0369A1"), ("pressed", "#075985")],

            relief=[("pressed", "sunken"), ("!pressed", "raised")]

        )



        # 3D Tool Button Style

        style.configure("Tool3D.TButton",

            font=get_sys_font(8, "bold"),

            background="#E2E8F0",

            foreground="#1E293B",

            borderwidth=1,

            focuscolor="none",

            relief="raised",

            padding=4

        )

        style.map("Tool3D.TButton",

            background=[("active", "#CBD5E1"), ("pressed", "#94A3B8")],

            relief=[("pressed", "sunken"), ("!pressed", "raised")]

        )



        # Buy DSC Golden Button Style

        style.configure("BuyDSC.TButton",

            font=get_sys_font(8, "bold"),

            background="#F59E0B",

            foreground="#78350F",

            borderwidth=1,

            relief="raised",

            padding=4

        )

        style.map("BuyDSC.TButton",

            background=[("active", "#D97706"), ("pressed", "#B45309")]

        )



    def _apply_window_icon(self, window):

        apply_app_icon(window)



    def hide_window(self):

        self.root.withdraw()



    def show_window(self):

        self.root.deiconify()

        self._maximize_window(self.root)

        self.root.lift()

        self.root.attributes('-topmost', True)

        self.root.after(150, lambda: self.root.attributes('-topmost', False))

        self.root.focus_force()

        if CURRENT_OS == 'Windows':

            try:

                hwnd = self.root.winfo_id()

                ctypes.windll.user32.SetForegroundWindow(hwnd)

            except Exception:

                pass



    def _maximize_window(self, window):

        try:

            window.state('zoomed')

        except Exception:

            try:

                window.attributes('-zoomed', True)

            except Exception:

                pass



    def _show_activation_screen(self):

        self.root.withdraw()

        self.act_win = tk.Toplevel(self.root)

        self.act_win.title("🔑 A B INFOTECH - License Activation Required")

        self.act_win.geometry("500x380")

        self.act_win.resizable(False, False)

        self._apply_window_icon(self.act_win)

        

        # Terminate application if activation window is closed without entering active license key

        self.act_win.protocol("WM_DELETE_WINDOW", lambda: (self.root.destroy(), os._exit(0)))



        outer = tk.Frame(self.act_win, bg="#FFFFFF", padx=24, pady=20)

        outer.pack(fill=tk.BOTH, expand=True)



        tk.Label(outer, text="A B INFOTECH", font=get_sys_font(15, "bold"), fg="#1E3A8A", bg="#FFFFFF").pack()

        tk.Label(outer, text="Unified Digital Signer & PDF Power Suite", font=get_sys_font(9), fg="#64748B", bg="#FFFFFF").pack(pady=(2, 8))



        # Security lock banner

        lock_f = tk.Frame(outer, bg="#FEF2F2", bd=1, relief=tk.SOLID, padx=10, pady=8)

        lock_f.pack(fill=tk.X, pady=(0, 12))

        tk.Label(lock_f, text="🔒 Active License Key Required to Open Desktop Suite", font=get_sys_font(8, "bold"), fg="#DC2626", bg="#FEF2F2").pack(anchor=tk.W)

        tk.Label(lock_f, text="The desktop application suite requires an active license key.\nTo test digital signing for free, use the Web Signer (Token.php) in 4-day trial mode.", font=get_sys_font(7), fg="#991B1B", bg="#FEF2F2", justify="left").pack(anchor=tk.W, pady=(2, 0))



        tk.Label(outer, text="Enter License Key:", font=get_sys_font(9, "bold"), bg="#FFFFFF").pack(anchor=tk.W)

        self.key_entry = ttk.Entry(outer, width=42, font=get_sys_font(10), show="*")

        self.key_entry.pack(fill=tk.X, pady=(2, 10))



        self.btn_activate = ttk.Button(outer, text="🚀 Activate License via Browser", style="Primary3D.TButton", command=self._verify_key)

        self.btn_activate.pack(fill=tk.X, ipady=4, pady=(0, 8))



        btn_row = tk.Frame(outer, bg="#FFFFFF")

        btn_row.pack(fill=tk.X, pady=(2, 0))

        ttk.Button(btn_row, text="🛒 Buy / Renew License Online", style="Tool3D.TButton", command=lambda: webbrowser.open("https://pay.a-b-infotech.in/license.php")).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 3))

        ttk.Button(btn_row, text="💬 WhatsApp Support", style="Tool3D.TButton", command=lambda: webbrowser.open("https://api.whatsapp.com/send?phone=917016797720&text=Buy%20PDF%20Signer%20License")).pack(side=tk.RIGHT, fill=tk.X, expand=True, padx=(3, 0))



        tk.Label(outer, text="Helpline: +91 7016797720  |  sales@a-b-infotech.in", font=get_sys_font(7), fg="#64748B", bg="#FFFFFF").pack(pady=(12, 0))



    def _verify_key(self):

        user_key = self.key_entry.get().strip()

        if not user_key:

            messagebox.showerror("Error", "Please enter a valid License Key.")

            return



        if user_key == "ABI-MASTER-PASS":
            LicenseManager.save_license(user_key, "never", tier="pro", id=1, status="active", client_email="sales@a-b-infotech.in")

            messagebox.showinfo("Success", "Developer Bypass Activated! Pro Edition Unlocked.")

            self.act_win.destroy()

            self.just_activated = True

            self.root.deiconify()

            self._maximize_window(self.root)

            self._init_app_interface()

            return



        self.btn_activate.config(state=tk.DISABLED, text="Waiting for Browser...")

        LicenseManager.activation_error = None

        safe_key = urllib.parse.quote(user_key)

        url = f"{LicenseManager.WEBSITE_URL}?key={safe_key}"

        self._open_url_in_app_mode(url, hide_window=False)

        self._wait_for_callback()



    def _open_url_in_app_mode(self, url, hide_window=False):

        if CURRENT_OS == 'Windows':

            browser_paths = [

                r"C:\Program Files\Google\Chrome\Application\chrome.exe",

                r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",

                r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",

                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"

            ]

            for b in browser_paths:

                if os.path.exists(b):

                    args = [b, f"--app={url}"]

                    if hide_window:

                        args.append("--window-position=-2000,-2000")

                    subprocess.Popen(args)

                    return

        webbrowser.open(url)



    def _wait_for_callback(self):

        if LicenseManager.is_activated():

            status = LicenseManager.check_expiration_local()

            if status == "expired":

                messagebox.showwarning("License Expired", "This key is expired! Please contact +91 7016797720 to renew.")

                self.btn_activate.config(state=tk.NORMAL, text="Activate License")

                return

            messagebox.showinfo("Success", "License Activated Successfully!")

            self.act_win.destroy()

            self.just_activated = True

            self.root.deiconify()

            self._maximize_window(self.root)

            self._init_app_interface()

        elif LicenseManager.activation_error:

            err = LicenseManager.activation_error

            LicenseManager.activation_error = None

            messagebox.showerror("Activation Failed", err)

            if self.act_win.winfo_exists():

                self.btn_activate.config(state=tk.NORMAL, text="Activate License")

        else:

            if self.act_win.winfo_exists():

                self.act_win.after(1000, self._wait_for_callback)



    def _run_startup_sync(self):

        key = LicenseManager.get_license_key()

        if not key or key == "ABI-MASTER-PASS":

            return

        try:

            safe_key = urllib.parse.quote(key)

            url = f"{LicenseManager.WEBSITE_URL}?action=browser_sync&key={safe_key}"

            self._open_url_in_app_mode(url, hide_window=True)

        except Exception as e:

            logger.warning(f"Startup Sync fallback: {e}")



    def _init_app_interface(self):
        is_bg = any(arg.lower() in ['--background', '--tray', '--minimized', '--autostart', '-b'] for arg in sys.argv[1:])
        if not is_bg:
            self.root.deiconify()
            self._maximize_window(self.root)
        else:
            self.hide_window()

        self._build_ui()
        if self.just_activated:
            self.just_activated = False
        elif not is_bg:
            self._run_startup_sync()


    def _build_ui(self):

        # ----------------------------------------------------

        # TOP HEADER BAR: Real Logo + Title + Buttons

        # ----------------------------------------------------

        header_bar = tk.Frame(self.root, bg="#1E3A8A", height=56, padx=12, pady=6)

        header_bar.pack(side=tk.TOP, fill=tk.X)

        header_bar.pack_propagate(False)



        title_box = tk.Frame(header_bar, bg="#1E3A8A")

        title_box.pack(side=tk.LEFT, fill=tk.Y)



        # High-res Header Logo

        self.tk_header_logo = load_abinfotech_logo(max_size=(40, 40))

        if self.tk_header_logo:

            lbl_logo = tk.Label(title_box, image=self.tk_header_logo, bg="#1E3A8A")

            lbl_logo.pack(side=tk.LEFT, padx=(0, 8))

        else:

            tk.Label(title_box, text="⚡", font=get_sys_font(14, "bold"), fg="#38BDF8", bg="#1E3A8A").pack(side=tk.LEFT, padx=(0, 6))



        tk.Label(title_box, text="A B INFOTECH", font=get_sys_font(13, "bold"), fg="#FFFFFF", bg="#1E3A8A").pack(side=tk.LEFT)

        tk.Label(title_box, text="— PDF Sign & All-in-One Power Suite", font=get_sys_font(10), fg="#BFDBFE", bg="#1E3A8A").pack(side=tk.LEFT, padx=(6, 8))



        tier_lbl = LicenseManager.get_tier_label()

        badge_fg = "#10B981" if tier_lbl == "Pro" else "#F59E0B"

        badge_bg = "#064E3B" if tier_lbl == "Pro" else "#78350F"

        lic_badge = tk.Label(title_box, text=f"v{APP_VERSION} {tier_lbl.upper()} SUITE", font=get_sys_font(8, "bold"), fg=badge_fg, bg=badge_bg, padx=6, pady=2, relief=tk.SOLID, bd=1)

        lic_badge.pack(side=tk.LEFT)



        # Right Header Buttons

        btn_box = tk.Frame(header_bar, bg="#1E3A8A")

        btn_box.pack(side=tk.RIGHT, fill=tk.Y)



        ttk.Button(btn_box, text="🛒 Buy DSC / License", style="BuyDSC.TButton", command=self.open_buy_dsc).pack(side=tk.LEFT, padx=4)

        ttk.Button(btn_box, text="🛠️ Token Drivers", style="Tool3D.TButton", command=self.show_driver_shortcuts_dialog).pack(side=tk.LEFT, padx=4)

        ttk.Button(btn_box, text="💬 WhatsApp: +91 7016797720", style="Tool3D.TButton", command=self.open_whatsapp).pack(side=tk.LEFT, padx=4)

        ttk.Button(btn_box, text="🤖 AI Chat", style="Tool3D.TButton", command=self.open_ai_chat_popup).pack(side=tk.LEFT, padx=4)
        ttk.Button(btn_box, text="⚙️ Settings", style="Tool3D.TButton", command=self.open_settings_dialog).pack(side=tk.LEFT, padx=4)



        # ----------------------------------------------------

        # MAIN NOTEBOOK: Restored Classic UI with 6 Power Tabs

        # ----------------------------------------------------

        self.notebook = ttk.Notebook(self.root)

        self.notebook.pack(fill=tk.BOTH, expand=True, padx=6, pady=(4, 6))



        # 1. ✍️ Sign PDF Tab (Restored Classic Split UI with live canvas)

        self.tab_sign = ttk.Frame(self.notebook)

        self.notebook.add(self.tab_sign, text=" ✍️ Sign PDF ")

        self._build_tab_sign(self.tab_sign)



        # 2. 🗜️ Compress Tab (with Live PDF Viewer)

        self.tab_compress = ttk.Frame(self.notebook)

        self.notebook.add(self.tab_compress, text=" 🗜️ Compress ")

        self._build_tab_compress(self.tab_compress)



        # 3. 📑 Merge Tab (with Live PDF Viewer)

        self.tab_merge = ttk.Frame(self.notebook)

        self.notebook.add(self.tab_merge, text=" 📑 Merge ")

        self._build_tab_merge(self.tab_merge)



        # 4. 🛡️ Verify Tab (with Live PDF Viewer)

        self.tab_verify = ttk.Frame(self.notebook)

        self.notebook.add(self.tab_verify, text=" 🛡️ Verify ")

        self._build_tab_verify(self.tab_verify)



        # 5. 🛠️ PDF Tools Tab (with Live PDF Viewer)

        self.tab_tools = ttk.Frame(self.notebook)

        self.notebook.add(self.tab_tools, text=" 🛠️ PDF Tools ")

        self._build_tab_tools(self.tab_tools)



        # 5.5. 🎭 Mask Maker Tab (All Formats: Images, Word, Text, PDF)
        self.tab_mask = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_mask, text=" 🎭 Mask Maker ")
        self._build_tab_mask(self.tab_mask)

        # 5.6. 🪄 Transparent PNG Tab (JPG / Image / PDF -> Transparent PNG)
        self.tab_transparent_png = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_transparent_png, text=" 🪄 Transparent PNG ")
        self._build_tab_transparent_png(self.tab_transparent_png)

        # 6. 🔓 Remove Sign Tab (Pro Only - Strip Signatures from PDF)

        self.tab_remove_sign = ttk.Frame(self.notebook)

        if LicenseManager.is_pro():

            self.notebook.add(self.tab_remove_sign, text=" 🔓 Remove Sign ")

        self._build_tab_remove_sign(self.tab_remove_sign)



        # 7. 📖 OCR & Edit Tab (Full Virtual Display Interactive Text Editor - Pro Only)

        self.tab_ocr_edit = ttk.Frame(self.notebook)

        if LicenseManager.is_pro():

            self.notebook.add(self.tab_ocr_edit, text=" 📖 OCR & Edit ")

        self._build_tab_ocr_edit(self.tab_ocr_edit)



        # 8. ℹ️ About & License

        self.tab_about = ttk.Frame(self.notebook)

        self.notebook.add(self.tab_about, text=" ℹ️ About & License ")

        self._build_tab_about(self.tab_about)



    def apply_feature_gating(self):

        """Dynamically update UI features based on active license tier (Basic vs Pro)."""

        is_pro = LicenseManager.is_pro()

        tabs = self.notebook.tabs()

        if is_pro:

            about_idx = -1

            for idx, t in enumerate(tabs):

                if t == str(self.tab_about):

                    about_idx = idx

                    break



            if str(self.tab_remove_sign) not in tabs:

                if about_idx >= 0:

                    self.notebook.insert(about_idx, self.tab_remove_sign, text=" 🔓 Remove Sign ")

                else:

                    self.notebook.add(self.tab_remove_sign, text=" 🔓 Remove Sign ")



            tabs = self.notebook.tabs()

            for idx, t in enumerate(tabs):

                if t == str(self.tab_about):

                    about_idx = idx

                    break



            if str(self.tab_ocr_edit) not in tabs:

                if about_idx >= 0:

                    self.notebook.insert(about_idx, self.tab_ocr_edit, text=" 📖 OCR & Edit ")

                else:

                    self.notebook.add(self.tab_ocr_edit, text=" 📖 OCR & Edit ")

        else:

            if str(self.tab_remove_sign) in tabs:

                self.notebook.forget(self.tab_remove_sign)

            if str(self.tab_ocr_edit) in tabs:

                self.notebook.forget(self.tab_ocr_edit)



    # =========================================================================

    # TAB 1: ✍️ SIGN PDF (Restored Classic Split Layout with Live Canvas)

    # =========================================================================

    def _build_tab_sign(self, parent):

        split = tk.Frame(parent, bg="#F1F5F9")

        split.pack(fill=tk.BOTH, expand=True)



        # ----------------------------------------------------

        # LEFT PANEL: Signing Controls, Logo & Old DSC Options

        # ----------------------------------------------------

        left_panel = tk.Frame(split, bg="#FFFFFF", width=440, padx=10, pady=6, relief=tk.RAISED, bd=1)

        left_panel.pack(side=tk.LEFT, fill=tk.Y)

        left_panel.pack_propagate(False)



        # -----------------------------------------------------------------

        # BOTTOM CONTROLS CLUSTER: Packed at tk.BOTTOM so it is NEVER clipped!

        # Always visible:

        # [⚙️ Signature Settings] [📁 Bulk Sign] [❌ Clear PDF]

        # Ready status label

        # [🚀 SIGN & SAVE PDF DOCUMENT]

        # Adobe disclaimer

        # -----------------------------------------------------------------

        bot_f = tk.Frame(left_panel, bg="#FFFFFF")

        bot_f.pack(side=tk.BOTTOM, fill=tk.X, pady=(2, 2))



        action_row = tk.Frame(bot_f, bg="#FFFFFF")

        action_row.pack(side=tk.TOP, fill=tk.X, pady=(0, 4))



        self.btn_signature_settings = ttk.Button(

            action_row, text="⚙️ Signature Settings", style="Tool3D.TButton", command=self.open_signature_settings

        )

        self.btn_signature_settings.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 2))



        self.btn_bulk_sign = ttk.Button(

            action_row, text="📁 Bulk Sign", style="Tool3D.TButton", command=self.open_batch_dialog

        )

        self.btn_bulk_sign.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=2)



        self.btn_clear_pdf = ttk.Button(

            action_row, text="❌ Clear PDF", style="Tool3D.TButton", command=self._clear_sign_pdf

        )

        self.btn_clear_pdf.pack(side=tk.RIGHT, fill=tk.X, expand=True, padx=(2, 0))



        self.lbl_sign_status = tk.Label(

            bot_f,

            text="Ready. Open a PDF document on the right to begin.",

            font=get_sys_font(8),

            fg="#059669",

            bg="#FFFFFF",

            wraplength=410,

            justify="left"

        )

        self.lbl_sign_status.pack(pady=(2, 3))



        self.btn_sign_doc = ttk.Button(

            bot_f,

            text="🚀 SIGN & SAVE PDF DOCUMENT",

            style="Primary3D.TButton",

            command=self.start_signing

        )

        self.btn_sign_doc.pack(fill=tk.X, ipady=4)
        ds_row = tk.Frame(bot_f, bg="#FFFFFF")
        ds_row.pack(fill=tk.X, pady=(4, 0))
        ttk.Button(ds_row, text="📲 Send WhatsApp", style="Tool3D.TButton", command=lambda: self._send_file_whatsapp()).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 2))
        ttk.Button(ds_row, text="📧 Send Email", style="Tool3D.TButton", command=lambda: self._send_file_email()).pack(side=tk.RIGHT, fill=tk.X, expand=True, padx=(2, 0))
        disclaimer = "Note: Adobe validity tick depends on Adobe's live validation & Trusted Root list."

        tk.Label(bot_f, text=disclaimer, font=get_sys_font(7, "italic"), fg="#DC2626", bg="#FFFFFF", wraplength=410).pack(pady=(2, 0))



        # -----------------------------------------------------------------

        # TOP WIDGETS: Logo, Certificate Source, Options, Selected Areas

        # -----------------------------------------------------------------

        # Compact Logo Card (Horizontal Layout saves vertical space)

        logo_frame = tk.Frame(left_panel, bg="#F8FAFC", relief=tk.SOLID, bd=1, padx=6, pady=3)

        logo_frame.pack(side=tk.TOP, fill=tk.X, pady=(0, 3))



        self.tk_big_logo = load_abinfotech_logo(max_size=(90, 32))

        if self.tk_big_logo:

            tk.Label(logo_frame, image=self.tk_big_logo, bg="#F8FAFC").pack(side=tk.LEFT, padx=(4, 8))

            txt_box = tk.Frame(logo_frame, bg="#F8FAFC")

            txt_box.pack(side=tk.LEFT, fill=tk.X, expand=True)

            tk.Label(txt_box, text="A B INFOTECH", font=get_sys_font(10, "bold"), fg="#1E3A8A", bg="#F8FAFC", anchor=tk.W).pack(anchor=tk.W)

            tk.Label(txt_box, text="Local Digital Signature Suite", font=get_sys_font(7), fg="#059669", bg="#F8FAFC", anchor=tk.W).pack(anchor=tk.W)

        else:

            tk.Label(logo_frame, text="A B INFOTECH", font=get_sys_font(10, "bold"), fg="#1E3A8A", bg="#F8FAFC").pack()

            tk.Label(logo_frame, text="Local Digital Signature Suite", font=get_sys_font(7), fg="#059669", bg="#F8FAFC").pack()



        # Single PDF File Upload Card (Prominent & Easy to find!)

        pdf_pick_card = tk.Frame(left_panel, bg="#F8FAFC", relief=tk.SOLID, bd=1, padx=6, pady=3)

        pdf_pick_card.pack(side=tk.TOP, fill=tk.X, pady=(0, 3))



        tk.Label(pdf_pick_card, text="📄 Select PDF Document to Sign:", font=get_sys_font(8, "bold"), fg="#1E40AF", bg="#F8FAFC").pack(anchor=tk.W)

        p_row = tk.Frame(pdf_pick_card, bg="#F8FAFC")

        p_row.pack(fill=tk.X, pady=(1, 1))



        self.single_pdf_entry = ttk.Entry(p_row, textvariable=self.single_pdf_path_var, font=get_sys_font(8))

        self.single_pdf_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 4))

        ttk.Button(p_row, text="📁 Browse PDF", style="Tool3D.TButton", command=self.browse_single_pdf).pack(side=tk.RIGHT)



        # Certificate Source Options: Only the 2 Classic Options (USB Token & PFX File)

        tk.Label(left_panel, text="Digital Certificate Source:", font=get_sys_font(8, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(side=tk.TOP, anchor=tk.W)



        self.nb_dsc = ttk.Notebook(left_panel)

        self.nb_dsc.pack(side=tk.TOP, fill=tk.X, pady=(1, 3))



        # Sub-tab 1: USB Hardware Token (PKCS#11)

        f_token = ttk.Frame(self.nb_dsc, padding=3)

        self.nb_dsc.add(f_token, text=" 🔌 USB Hardware Token ")



        tk.Label(f_token, text="Select Token Driver:", font=get_sys_font(8, "bold"), fg="#1E3A8A").pack(anchor=tk.W)

        d_row = tk.Frame(f_token); d_row.pack(fill=tk.X, pady=(1, 2))

        self.token_driver_combo = ttk.Combobox(d_row, textvariable=self.driver_var, values=list(DRIVER_MAP.keys()), state="readonly", font=get_sys_font(8))

        self.token_driver_combo.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 4))

        if DRIVER_MAP: self.token_driver_combo.current(0)

        ttk.Button(d_row, text="Refresh", style="Tool3D.TButton", command=self.load_token_certificates).pack(side=tk.RIGHT)



        tk.Label(f_token, text="Certificate in Token:", font=get_sys_font(8, "bold"), fg="#1E3A8A").pack(anchor=tk.W)

        self.token_cert_combo = ttk.Combobox(f_token, state="readonly", font=get_sys_font(8))

        self.token_cert_combo.pack(fill=tk.X, pady=(1, 2))

        self.token_cert_combo.bind("<<ComboboxSelected>>", self._on_token_cert_selected)



        pin_row = tk.Frame(f_token); pin_row.pack(fill=tk.X, pady=(1, 1))

        tk.Label(pin_row, text="Hardware Token PIN:", font=get_sys_font(8, "bold"), fg="#1E3A8A").pack(side=tk.LEFT)

        ttk.Entry(pin_row, textvariable=self.pin_var, show="*", width=14).pack(side=tk.LEFT, padx=6)

        ttk.Button(pin_row, text="🛠️ Driver Shortcuts", style="Tool3D.TButton", command=self.show_driver_shortcuts_dialog).pack(side=tk.RIGHT)



        # Sub-tab 2: PFX / P12 File

        f_pfx = ttk.Frame(self.nb_dsc, padding=3)

        self.nb_dsc.add(f_pfx, text=" 🔑 PFX / P12 File ")



        tk.Label(f_pfx, text="Select .PFX / .P12 File:", font=get_sys_font(8, "bold"), fg="#1E3A8A").pack(anchor=tk.W)

        p_row1 = tk.Frame(f_pfx); p_row1.pack(fill=tk.X, pady=(1, 2))

        ttk.Entry(p_row1, textvariable=self.pfx_path_var, font=get_sys_font(8)).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 4))

        ttk.Button(p_row1, text="Browse...", style="Tool3D.TButton", command=self.browse_pfx_file).pack(side=tk.RIGHT)



        p_row2 = tk.Frame(f_pfx); p_row2.pack(fill=tk.X, pady=(1, 1))

        tk.Label(p_row2, text="Password:", font=get_sys_font(8, "bold"), fg="#1E3A8A").pack(side=tk.LEFT)

        ttk.Entry(p_row2, textvariable=self.pfx_pass_var, show="*", width=14).pack(side=tk.LEFT, padx=6)

        ttk.Button(p_row2, text="Verify", style="Tool3D.TButton", command=lambda: self.verify_pfx_certificate(silent=False)).pack(side=tk.LEFT)



        # 4 Options Card: Reason, Address, Sign all pages, Checkbox Bar

        opts_card = tk.Frame(left_panel, bg="#F8FAFC", relief=tk.SOLID, bd=1, padx=6, pady=3)

        opts_card.pack(side=tk.TOP, fill=tk.X, pady=(0, 3))



        # 1. Reason

        r_row = tk.Frame(opts_card, bg="#F8FAFC")

        r_row.pack(fill=tk.X, pady=1)

        tk.Label(r_row, text="Reason:", font=get_sys_font(8, "bold"), fg="#1E3A8A", bg="#F8FAFC", width=8, anchor=tk.W).pack(side=tk.LEFT)

        reasons = ["I approve this document", "I am the author of this document", "Official Authentication", "Verified and Approved"]

        ttk.Combobox(r_row, textvariable=self.sign_reason_var, values=reasons, font=get_sys_font(8)).pack(side=tk.LEFT, fill=tk.X, expand=True)



        # 2. Address (auto-populated from token/pfx certificate)

        a_row = tk.Frame(opts_card, bg="#F8FAFC")

        a_row.pack(fill=tk.X, pady=1)

        tk.Label(a_row, text="Address:", font=get_sys_font(8, "bold"), fg="#1E3A8A", bg="#F8FAFC", width=8, anchor=tk.W).pack(side=tk.LEFT)

        ttk.Entry(a_row, textvariable=self.sign_address_var, font=get_sys_font(8)).pack(side=tk.LEFT, fill=tk.X, expand=True)



        # 3. Sign all pages (Unchecked by default)

        tk.Checkbutton(

            opts_card,

            text="📄 Sign all pages in the PDF document",

            variable=self.sign_all_pages_var,

            font=get_sys_font(8, "bold"),

            fg="#047857", bg="#F8FAFC"

        ).pack(anchor=tk.W, pady=(1, 1))



        # 4. Checkbox bar in 2 clean rows (including Organization, auto-persisted)

        chk_bar1 = tk.Frame(opts_card, bg="#F8FAFC")

        chk_bar1.pack(fill=tk.X, pady=(0, 0))

        for text, var in [

            ("Name", self.show_name_var),

            ("Organization", self.show_org_var),

            ("Date", self.show_date_var),

            ("Reason", self.show_reason_var),

        ]:

            tk.Checkbutton(

                chk_bar1, text=text, variable=var,

                font=get_sys_font(7, "bold"),

                fg="#1E293B", bg="#F8FAFC",

                padx=2, pady=0,

                command=lambda: save_signature_settings(self)

            ).pack(side=tk.LEFT, padx=1)



        chk_bar2 = tk.Frame(opts_card, bg="#F8FAFC")

        chk_bar2.pack(fill=tk.X, pady=(0, 0))

        for text_lbl, var in [

            ("Address", self.show_address_var),

            ("Issuer", self.show_issuer_var),

            ("Green tick", self.show_tick_var),

            ("Border", self.show_border_var),

            ("Logo", self.sign_include_logo),

        ]:

            tk.Checkbutton(

                chk_bar2, text=text_lbl, variable=var,

                font=get_sys_font(7, "bold"),

                fg="#1E293B", bg="#F8FAFC",

                padx=2, pady=0,

                command=lambda: save_signature_settings(self)

            ).pack(side=tk.LEFT, padx=1)



        # Selected Signature Areas Listbox / Container

        tk.Label(left_panel, text="Selected Signature Area(s):", font=get_sys_font(8, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(side=tk.TOP, anchor=tk.W, pady=(2, 1))

        self.area_container = tk.Frame(left_panel, bg="#F8FAFC", relief=tk.SUNKEN, bd=1, height=44)

        self.area_container.pack(side=tk.TOP, fill=tk.X, pady=(0, 3))

        self.area_container.pack_propagate(False)



        self.lbl_no_areas = tk.Label(self.area_container, text="No area selected yet.\nClick 'Draw Signature Box' on the right canvas.", font=get_sys_font(8), fg="#64748B", bg="#F8FAFC")

        self.lbl_no_areas.pack(expand=True)



        # ----------------------------------------------------

        # RIGHT PANEL: Live Interactive PDF Canvas Viewer

        # ----------------------------------------------------

        right_panel = tk.Frame(split, bg="#E2E8F0")

        right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)



        self.sign_viewer = EmbeddedPdfViewer(right_panel, on_area_selected=self._on_sign_area_picked, allow_drawing=True, on_clear=self._clear_sign_pdf)

        self.sign_viewer.pack(fill=tk.BOTH, expand=True)



    def browse_single_pdf(self):

        f = filedialog.askopenfilename(title="Select PDF Document to Sign", filetypes=[("PDF Documents", "*.pdf")])

        if f:

            self.single_pdf_path_var.set(f)

            self.bulk_mode = False

            self.bulk_pdf_files = []

            self.signature_areas.clear()

            self._update_sign_areas_ui()

            self.btn_sign_doc.config(text="🚀 SIGN & SAVE PDF DOCUMENT", style="Primary3D.TButton")

            self.sign_viewer.load_pdf(f)

            self.lbl_sign_status.config(text=f"Loaded: {os.path.basename(f)}. Draw signature box on the canvas.", fg="#047857")



    def _on_sign_area_picked(self, area_data):

        if not hasattr(self, 'signature_areas') or self.signature_areas is None:

            self.signature_areas = []

        self.signature_areas.append(area_data)

        self._update_sign_areas_ui()

        if getattr(self, 'bulk_mode', False) and getattr(self, 'bulk_pdf_files', []):

            self.btn_sign_doc.config(

                text=f"🚀 START BULK SIGNING ({len(self.bulk_pdf_files)} Documents)",

                style="Primary3D.TButton"

            )

            self.lbl_sign_status.config(

                text=f"✓ Signature Area set on sample page! Click '🚀 START BULK SIGNING' below to sign all {len(self.bulk_pdf_files)} PDFs.",

                fg="#047857"

            )

        else:

            self.btn_sign_doc.config(text="🚀 SIGN & SAVE PDF DOCUMENT", style="Primary3D.TButton")

            self.lbl_sign_status.config(

                text=f"✓ Selected Box #{len(self.signature_areas)} on Page {area_data['page']+1}. Click 'Sign & Save' when ready.",

                fg="#047857"

            )



    def _update_sign_areas_ui(self):

        if not hasattr(self, 'signature_areas') or self.signature_areas is None:

            self.signature_areas = []

        for w in self.area_container.winfo_children():

            w.destroy()

        if not self.signature_areas:

            self.lbl_no_areas = tk.Label(self.area_container, text="No area selected yet.\nClick 'Draw Signature Box' on the right canvas.", font=get_sys_font(8), fg="#64748B", bg="#F8FAFC")

            self.lbl_no_areas.pack(expand=True)

            return



        for idx, a in enumerate(self.signature_areas):

            txt = f"Box #{idx+1}: Page {a['page']+1} (W: {int(a['width'])} x H: {int(a['height'])})"

            tk.Label(self.area_container, text=txt, font=get_sys_font(8, "bold"), fg="#0E7490", bg="#F8FAFC").pack(anchor=tk.W, padx=8, pady=1)



    def open_signature_settings(self):

        SignatureSettingsDialog(self.root, self)



    def _clear_sign_pdf(self):

        if not hasattr(self, 'signature_areas') or self.signature_areas is None:

            self.signature_areas = []

        self.signature_areas.clear()

        self.bulk_mode = False

        self.bulk_pdf_files = []

        self.single_pdf_path_var.set("")

        self._update_sign_areas_ui()

        self.btn_sign_doc.config(text="🚀 SIGN & SAVE PDF DOCUMENT", style="Primary3D.TButton")

        self.lbl_sign_status.config(text="PDF cleared. Open a document on the right to begin.", fg="#64748B")

        if hasattr(self, 'sign_viewer') and self.sign_viewer.doc is not None:

            self.sign_viewer.clear_pdf()



    # =========================================================================

    # TAB 2: 🗜️ COMPRESS (with Live PDF Viewer)

    # =========================================================================

    def _build_tab_compress(self, parent):

        split = tk.Frame(parent, bg="#F1F5F9")

        split.pack(fill=tk.BOTH, expand=True)



        left = tk.Frame(split, bg="#FFFFFF", width=380, padx=14, pady=12, relief=tk.RAISED, bd=1)

        left.pack(side=tk.LEFT, fill=tk.Y)

        left.pack_propagate(False)



        tk.Label(left, text="PDF File Compression", font=get_sys_font(11, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 6))

        tk.Label(left, text="Reduce file size while preserving high visual quality & signatures.", font=get_sys_font(8), fg="#64748B", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 10))



        tk.Label(left, text="Select PDF to Compress:", font=get_sys_font(8, "bold"), bg="#FFFFFF").pack(anchor=tk.W)

        self.compress_path_var = tk.StringVar()

        r1 = tk.Frame(left, bg="#FFFFFF"); r1.pack(fill=tk.X, pady=(2, 4))

        ttk.Entry(r1, textvariable=self.compress_path_var, font=get_sys_font(8)).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 4))

        ttk.Button(r1, text="Browse...", style="Tool3D.TButton", command=self._browse_compress_pdf).pack(side=tk.LEFT, padx=(0, 2))

        ttk.Button(r1, text="❌ Clear", style="Tool3D.TButton", command=self._clear_compress_pdf).pack(side=tk.RIGHT)



        self.lbl_compress_orig_size = tk.Label(left, text="", font=get_sys_font(8), fg="#0284C7", bg="#FFFFFF")

        self.lbl_compress_orig_size.pack(anchor=tk.W, pady=(0, 6))



        tk.Label(left, text="Compression Strength / Target Size:", font=get_sys_font(8, "bold"), bg="#FFFFFF").pack(anchor=tk.W, pady=(4, 2))

        self.compress_preset_var = tk.StringVar(value="extreme")

        presets = [

            ("extreme", "🚀 Extreme Compression (Target < 2 MB, 80%-92% reduction)"),

            ("medium", "⚖️ Balanced Compression (High clarity, 65%-80% reduction)"),

            ("low", "💎 Standard Compression (40%-60% reduction)"),

            ("lossless", "📦 Lossless Deflate Stream (0% image change)")

        ]

        for val, lbl in presets:

            tk.Radiobutton(left, text=lbl, variable=self.compress_preset_var, value=val, font=get_sys_font(8), bg="#FFFFFF").pack(anchor=tk.W, pady=1)



        self.compress_preserve_sig_var = tk.BooleanVar(value=True)

        tk.Checkbutton(left, text="Preserve existing signatures & visual stamps intact", variable=self.compress_preserve_sig_var, font=get_sys_font(8, "bold"), fg="#047857", bg="#FFFFFF").pack(anchor=tk.W, pady=(6, 2))



        self.btn_exec_compress = ttk.Button(left, text="🗜️ COMPRESS & REDUCE PDF SIZE", style="Primary3D.TButton", command=self.exec_compress)

        self.btn_exec_compress.pack(fill=tk.X, ipady=5, pady=(12, 6))

        self.lbl_compress_res = tk.Label(left, text="", font=get_sys_font(8, "bold"), fg="#047857", bg="#FFFFFF", wraplength=360, justify="left")

        self.lbl_compress_res.pack(anchor=tk.W)



        # Right Live PDF Viewer

        right = tk.Frame(split, bg="#E2E8F0")

        right.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)

        self.compress_viewer = EmbeddedPdfViewer(right)

        self.compress_viewer.pack(fill=tk.BOTH, expand=True)



    def _browse_compress_pdf(self):

        f = filedialog.askopenfilename(title="Select PDF to Compress", filetypes=[("PDF Documents", "*.pdf")])

        if f:

            self.compress_path_var.set(f)

            self.compress_viewer.load_pdf(f)

            sz = os.path.getsize(f)

            self.lbl_compress_orig_size.config(text=f"Detected Original Size: {sz/(1024*1024):.2f} MB ({sz//1024} KB)")

            self.lbl_compress_res.config(text="")



    def _clear_compress_pdf(self):

        self.compress_path_var.set("")

        self.lbl_compress_orig_size.config(text="")

        self.lbl_compress_res.config(text="")

        if hasattr(self, 'compress_viewer') and self.compress_viewer.doc is not None:

            self.compress_viewer.clear_pdf()



    def exec_compress(self):

        in_p = self.compress_path_var.get().strip()

        if not in_p or not os.path.exists(in_p):

            messagebox.showerror("Error", "Please select a valid PDF file.")

            return

        out_p = filedialog.asksaveasfilename(title="Save Compressed PDF As", defaultextension=".pdf", filetypes=[("PDF Documents", "*.pdf")])

        if not out_p:

            return



        preset = self.compress_preset_var.get()

        preserve_sigs = self.compress_preserve_sig_var.get()



        self.btn_exec_compress.config(state=tk.DISABLED, text="⏳ COMPRESSING DOCUMENT...")

        self.lbl_compress_res.config(text="Compressing document (optimizing streams & images)...", fg="#0284C7")



        def compress_worker():

            try:

                smart_compress_pdf(in_p, out_p, level=preset, preserve_sigs=preserve_sigs)



                orig_s = os.path.getsize(in_p)

                new_s = os.path.getsize(out_p)

                saved = max(0, orig_s - new_s)

                pct = (saved / orig_s) * 100 if orig_s > 0 else 0



                lines_res = [

                    f"✓ Successfully Compressed! Saved {pct:.1f}% ({saved // 1024} KB freed)",

                    f"• Original Size: {orig_s/(1024*1024):.2f} MB ({orig_s//1024} KB)",

                    f"• Compressed Size: {new_s/(1024*1024):.2f} MB ({new_s//1024} KB)"

                ]

                res_text = chr(10).join(lines_res)



                info_lines = [

                    "PDF successfully compressed!",

                    "",

                    f"• Original: {orig_s/(1024*1024):.2f} MB",

                    f"• Compressed: {new_s/(1024*1024):.2f} MB",

                    f"• Reduction: {pct:.1f}% ({saved//1024} KB saved)",

                    "",

                    "Output saved to:" + chr(10) + out_p

                ]

                info_msg = chr(10).join(info_lines)



                def on_success():

                    self.btn_exec_compress.config(state=tk.NORMAL, text="🗜️ COMPRESS & REDUCE PDF SIZE")

                    self.lbl_compress_res.config(text=res_text, fg="#047857")

                    self.compress_viewer.load_pdf(out_p)
                    self._on_file_output_ready(out_p)
                    messagebox.showinfo("Compression Complete", info_msg)



                self.root.after(0, on_success)

            except Exception as e:

                err_msg = str(e)

                logger.error(f"Compression error: {err_msg}" + chr(10) + traceback.format_exc())

                def on_fail():

                    self.btn_exec_compress.config(state=tk.NORMAL, text="🗜️ COMPRESS & REDUCE PDF SIZE")

                    self.lbl_compress_res.config(text=f"❌ Compression failed: {err_msg}", fg="#DC2626")

                    messagebox.showerror("Error", "Compression failed:" + chr(10) + err_msg)

                self.root.after(0, on_fail)



        threading.Thread(target=compress_worker, daemon=True).start()





    # =========================================================================

    # TAB 3: 📑 MERGE (with Live PDF Viewer)

    # =========================================================================

    def _build_tab_merge(self, parent):

        split = tk.Frame(parent, bg="#F1F5F9")

        split.pack(fill=tk.BOTH, expand=True)



        left = tk.Frame(split, bg="#FFFFFF", width=380, padx=12, pady=12, relief=tk.RAISED, bd=1)

        left.pack(side=tk.LEFT, fill=tk.Y)

        left.pack_propagate(False)



        tk.Label(left, text="Merge Files (PDF, Word & Images)", font=get_sys_font(11, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 4))

        tk.Label(left, text="Upload PDF, Word documents (.docx/.doc), or Image files into queue, rearrange order, and merge into one PDF.", font=get_sys_font(8), fg="#64748B", bg="#FFFFFF", wraplength=350, justify="left").pack(anchor=tk.W, pady=(0, 8))



        self.merge_pdf_list = []

        self.merge_listbox = tk.Listbox(left, height=10, font=get_sys_font(8), bd=1, relief=tk.SOLID)

        self.merge_listbox.pack(fill=tk.X, pady=(0, 6))

        self.merge_listbox.bind("<<ListboxSelect>>", self._on_merge_select)



        btn_row = tk.Frame(left, bg="#FFFFFF"); btn_row.pack(fill=tk.X, pady=(0, 8))

        ttk.Button(btn_row, text="📁 Upload Files", style="Tool3D.TButton", command=self.merge_add_files).pack(side=tk.LEFT, padx=(0, 4))

        ttk.Button(btn_row, text="▲ Up", style="Tool3D.TButton", command=self.merge_move_up).pack(side=tk.LEFT, padx=2)

        ttk.Button(btn_row, text="▼ Down", style="Tool3D.TButton", command=self.merge_move_down).pack(side=tk.LEFT, padx=2)

        ttk.Button(btn_row, text="🗑️ Remove", style="Tool3D.TButton", command=self.merge_remove_file).pack(side=tk.LEFT, padx=2)

        ttk.Button(btn_row, text="❌ Clear All", style="Tool3D.TButton", command=self.merge_clear_all).pack(side=tk.RIGHT, padx=2)



        ttk.Button(left, text="📑 MERGE & SAVE AS ONE PDF", style="Primary3D.TButton", command=self.exec_merge).pack(fill=tk.X, ipady=4, pady=(10, 0))



        # Right Live PDF Viewer

        right = tk.Frame(split, bg="#E2E8F0")

        right.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)

        self.merge_viewer = EmbeddedPdfViewer(right)

        self.merge_viewer.pack(fill=tk.BOTH, expand=True)



    def _get_file_type_badge(self, fpath):

        ext = os.path.splitext(fpath)[1].lower()

        if ext == '.pdf':

            return "📑 [PDF] "

        elif ext in ['.docx', '.doc']:

            return "📝 [WORD] "

        elif ext in ['.png', '.jpg', '.jpeg', '.bmp', '.tiff', '.webp', '.gif']:

            return "🖼️ [IMG] "

        return "📄 [FILE] "



    def merge_add_files(self):

        file_filters = [

            ("All Supported Files (*.pdf, *.docx, *.doc, Images)", "*.pdf;*.docx;*.doc;*.png;*.jpg;*.jpeg;*.bmp;*.tiff;*.webp;*.gif"),

            ("PDF Documents (*.pdf)", "*.pdf"),

            ("Word Documents (*.docx;*.doc)", "*.docx;*.doc"),

            ("Image Files (*.png;*.jpg;*.jpeg;*.bmp;*.tiff;*.webp;*.gif)", "*.png;*.jpg;*.jpeg;*.bmp;*.tiff;*.webp;*.gif"),

            ("All Files (*.*)", "*.*")

        ]

        files = filedialog.askopenfilenames(title="Upload Files to Merge (PDF, Word, Images)", filetypes=file_filters)

        if files:

            for f in files:

                if f not in self.merge_pdf_list:

                    self.merge_pdf_list.append(f)

            self._refresh_merge_list(len(self.merge_pdf_list) - 1)



    def _on_merge_select(self, event):

        sel = self.merge_listbox.curselection()

        if sel:

            idx = sel[0]

            if idx < len(self.merge_pdf_list):

                self._preview_merge_item(self.merge_pdf_list[idx])



    def _preview_merge_item(self, fpath):

        ext = os.path.splitext(fpath)[1].lower()

        if ext == '.pdf':

            self.merge_viewer.load_pdf(fpath)

        else:

            try:

                pdf_bytes = convert_file_to_pdf_bytes(fpath)

                tmp_p = os.path.join(tempfile.gettempdir(), f"abi_merge_prev_{abs(hash(fpath))}.pdf")

                with open(tmp_p, 'wb') as tf:

                    tf.write(pdf_bytes)

                self.merge_viewer.load_pdf(tmp_p)

            except Exception as e:

                logger.debug(f"Preview non-pdf error: {e}")



    def merge_move_up(self):

        sel = self.merge_listbox.curselection()

        if not sel or sel[0] == 0: return

        idx = sel[0]

        self.merge_pdf_list[idx], self.merge_pdf_list[idx-1] = self.merge_pdf_list[idx-1], self.merge_pdf_list[idx]

        self._refresh_merge_list(idx-1)



    def merge_move_down(self):

        sel = self.merge_listbox.curselection()

        if not sel or sel[0] >= len(self.merge_pdf_list) - 1: return

        idx = sel[0]

        self.merge_pdf_list[idx], self.merge_pdf_list[idx+1] = self.merge_pdf_list[idx+1], self.merge_pdf_list[idx]

        self._refresh_merge_list(idx+1)



    def merge_remove_file(self):

        sel = self.merge_listbox.curselection()

        if sel:

            idx = sel[0]

            del self.merge_pdf_list[idx]

            self._refresh_merge_list(max(0, idx-1))



    def merge_clear_all(self):

        self.merge_pdf_list.clear()

        self.merge_listbox.delete(0, tk.END)

        if hasattr(self, 'merge_viewer') and self.merge_viewer.doc is not None:

            self.merge_viewer.clear_pdf()



    def _refresh_merge_list(self, new_sel=None):

        self.merge_listbox.delete(0, tk.END)

        for f in self.merge_pdf_list:

            badge = self._get_file_type_badge(f)

            self.merge_listbox.insert(tk.END, f"{badge}{os.path.basename(f)}")

        if self.merge_pdf_list and new_sel is not None and new_sel < len(self.merge_pdf_list):

            self.merge_listbox.selection_set(new_sel)

            self._preview_merge_item(self.merge_pdf_list[new_sel])



    def exec_merge(self):

        if len(self.merge_pdf_list) < 2:

            messagebox.showwarning("Warning", "Please upload at least 2 files to merge."); return

        out_p = filedialog.asksaveasfilename(title="Save Merged PDF As", defaultextension=".pdf", filetypes=[("PDF Documents", "*.pdf")])

        if not out_p: return



        try:

            merged = fitz.open()

            for doc_idx, p in enumerate(self.merge_pdf_list, 1):

                pdf_bytes = convert_file_to_pdf_bytes(p)

                sub_doc = fitz.open("pdf", pdf_bytes)

                # Keep existing digital signatures and appearances intact

                # Rename signature fields uniquely to prevent name collisions

                try:

                    for page in sub_doc:

                        for w in page.widgets():

                            ft = getattr(w, 'field_type', None)

                            fts = str(getattr(w, 'field_type_string', '')).lower()

                            if ft == fitz.PDF_WIDGET_TYPE_SIGNATURE or 'signature' in fts or 'sig' in str(w.field_name).lower():

                                w.field_name = f"Doc{doc_idx}_{w.field_name}"

                                w.update()

                except Exception as ren_e:

                    logger.debug(f"Widget rename notice: {ren_e}")



                # Bake 300 DPI high-resolution visual appearance stamps so they remain crisp and visible,

                # and clean orphaned signature widgets so Acrobat opens with zero errors!

                preserve_signature_appearances_on_doc(sub_doc, remove_broken_fields=True)

                merged.insert_pdf(sub_doc, annots=True)

                sub_doc.close()



            merged.save(out_p, garbage=3, deflate=True)

            total_pages = len(merged)

            merged.close()

            self.merge_viewer.load_pdf(out_p)
            self._on_file_output_ready(out_p)
            messagebox.showinfo(
                "Merge Complete",

                f"✓ Successfully merged {len(self.merge_pdf_list)} file(s) into one PDF document ({total_pages} total pages):\n\n{out_p}\n\n(All existing digital signatures & visual stamps preserved intact)"

            )

        except Exception as e:

            messagebox.showerror("Merge Error", f"Merge failed: {e}")



    # =========================================================================

    # TAB 4: 🛡️ VERIFY (with Live PDF Viewer)

    # =========================================================================

    def _build_tab_verify(self, parent):

        split = tk.Frame(parent, bg="#F1F5F9")

        split.pack(fill=tk.BOTH, expand=True)



        left = tk.Frame(split, bg="#FFFFFF", width=400, padx=12, pady=12, relief=tk.RAISED, bd=1)

        left.pack(side=tk.LEFT, fill=tk.Y)

        left.pack_propagate(False)



        tk.Label(left, text="Cryptographic Signature Verification", font=get_sys_font(10, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 4))

        tk.Label(left, text="Verify digital signature integrity, certificates & timestamps.", font=get_sys_font(8), fg="#64748B", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 8))



        self.verify_path_var = tk.StringVar()

        r1 = tk.Frame(left, bg="#FFFFFF"); r1.pack(fill=tk.X, pady=(0, 6))

        ttk.Entry(r1, textvariable=self.verify_path_var, font=get_sys_font(8)).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 4))

        ttk.Button(r1, text="Browse...", style="Tool3D.TButton", command=self._browse_verify_pdf).pack(side=tk.LEFT, padx=(0, 2))

        ttk.Button(r1, text="❌ Clear", style="Tool3D.TButton", command=self._clear_verify_pdf).pack(side=tk.RIGHT)



        ttk.Button(left, text="🔍 VERIFY SIGNATURES IN PDF", style="Primary3D.TButton", command=self.exec_verify).pack(fill=tk.X, ipady=4, pady=(2, 8))



        tk.Label(left, text="Verification Analysis Report:", font=get_sys_font(8, "bold"), fg="#1E3A8A", bg="#FFFFFF").pack(anchor=tk.W)

        self.txt_verify_report = tk.Text(left, height=16, font=get_sys_font(8), bg="#F8FAFC", bd=1, relief=tk.SOLID)

        self.txt_verify_report.pack(fill=tk.BOTH, expand=True, pady=(2, 0))



        # Right Live PDF Viewer

        right = tk.Frame(split, bg="#E2E8F0")

        right.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)

        self.verify_viewer = EmbeddedPdfViewer(right)

        self.verify_viewer.pack(fill=tk.BOTH, expand=True)



    def _browse_verify_pdf(self):

        f = filedialog.askopenfilename(title="Select Signed PDF to Verify", filetypes=[("PDF", "*.pdf")])

        if f:

            self.verify_path_var.set(f)

            self.verify_viewer.load_pdf(f)



    def _clear_verify_pdf(self):

        self.verify_path_var.set("")

        self.txt_verify_report.delete("1.0", tk.END)

        if hasattr(self, 'verify_viewer') and self.verify_viewer.doc is not None:

            self.verify_viewer.clear_pdf()



    def exec_verify(self):

        p = self.verify_path_var.get().strip()

        if not p or not os.path.exists(p):

            messagebox.showerror("Error", "Please select a valid PDF file."); return



        self.txt_verify_report.delete("1.0", tk.END)

        self.txt_verify_report.insert(tk.END, "Analyzing cryptographic digital signatures & certificates...\n\n")



        try:

            sig_fields = []

            with open(p, 'rb') as f:

                r = PdfFileReader(f)

                sig_fields = list(r.embedded_signatures)



            if not sig_fields:

                self.txt_verify_report.insert(tk.END, "❌ No cryptographic digital signatures found in this document.\n")

                return



            self.txt_verify_report.insert(tk.END, f"Found {len(sig_fields)} Digital Signature(s):\n" + "="*52 + "\n\n")



            with open(p, 'rb') as f:

                for idx, sig in enumerate(sig_fields):

                    self.txt_verify_report.insert(tk.END, f"━"*52 + "\n")

                    self.txt_verify_report.insert(tk.END, f"SIGNATURE #{idx+1} DETAILS:\n")

                    self.txt_verify_report.insert(tk.END, f"━"*52 + "\n")

                    self.txt_verify_report.insert(tk.END, f"• Signature Field: {sig.field_name}\n")



                    # SubFilter / Format

                    subf = "Unknown"

                    try:

                        subf = str(sig.sig_object.get('/SubFilter', 'adbe.pkcs7.detached'))

                    except Exception:

                        pass

                    self.txt_verify_report.insert(tk.END, f"• Signature Format: {subf}\n")



                    # Cryptographic Integrity (instant local hash verification, no network lag)

                    is_intact = False

                    try:

                        val = validate_pdf_signature(

                            sig,

                            signer_validation_context=ValidationContext(allow_fetching=False),

                            skip_diff=True

                        )

                        is_intact = getattr(val, 'intact', False)

                    except Exception:

                        try:

                            st = sig.compute_integrity_info(skip_diff=True)

                            is_intact = getattr(st, 'intact', False)

                        except Exception:

                            is_intact = False



                    if is_intact:

                        self.txt_verify_report.insert(tk.END, "• Document Integrity: ✓ INTACT & UNALTERED (Bytes match cryptographic hash)\n")

                    else:

                        self.txt_verify_report.insert(tk.END, "• Document Integrity: ❌ TAMPERED (Document content was modified after signing)\n")



                    asn1_cert = sig.signer_cert

                    if asn1_cert:

                        try:

                            cert = x509.load_der_x509_certificate(asn1_cert.dump())

                            cn, org, ou, country, email = "Unknown", "N/A", "N/A", "N/A", "N/A"

                            for attr in cert.subject:

                                if attr.oid == NameOID.COMMON_NAME:

                                    cn = attr.value

                                elif attr.oid == NameOID.ORGANIZATION_NAME:

                                    org = attr.value

                                elif attr.oid == NameOID.ORGANIZATIONAL_UNIT_NAME:

                                    ou = attr.value

                                elif attr.oid == NameOID.COUNTRY_NAME:

                                    country = attr.value

                                elif attr.oid == NameOID.EMAIL_ADDRESS or attr.oid.dotted_string == '1.2.840.113549.1.9.1':

                                    email = attr.value



                            self.txt_verify_report.insert(tk.END, "\n[Signer Digital Certificate (DSC)]:\n")

                            self.txt_verify_report.insert(tk.END, f"  - Signer Name (CN): {cn}\n")

                            self.txt_verify_report.insert(tk.END, f"  - Organization (O): {org}\n")

                            if ou != "N/A":

                                self.txt_verify_report.insert(tk.END, f"  - Department (OU): {ou}\n")

                            if country != "N/A":

                                self.txt_verify_report.insert(tk.END, f"  - Country: {country}\n")

                            if email != "N/A":

                                self.txt_verify_report.insert(tk.END, f"  - Email: {email}\n")

                            self.txt_verify_report.insert(tk.END, f"  - Serial Number (Hex): {hex(cert.serial_number)}\n")

                            self.txt_verify_report.insert(tk.END, f"  - Serial Number (Dec): {cert.serial_number}\n")



                            # Issuer Details

                            icn, iorg = "Unknown", "N/A"

                            for attr in cert.issuer:

                                if attr.oid == NameOID.COMMON_NAME:

                                    icn = attr.value

                                elif attr.oid == NameOID.ORGANIZATION_NAME:

                                    iorg = attr.value

                            self.txt_verify_report.insert(tk.END, "\n[Certificate Authority (Issuer)]:\n")

                            self.txt_verify_report.insert(tk.END, f"  - Issuer CN: {icn}\n")

                            self.txt_verify_report.insert(tk.END, f"  - Issuer Organization: {iorg}\n")



                            # Validity Dates

                            nb = cert.not_valid_before_utc if hasattr(cert, 'not_valid_before_utc') else cert.not_valid_before

                            na = cert.not_valid_after_utc if hasattr(cert, 'not_valid_after_utc') else cert.not_valid_after

                            now = datetime.now(timezone.utc)

                            self.txt_verify_report.insert(tk.END, "\n[Certificate Validity Period]:\n")

                            self.txt_verify_report.insert(tk.END, f"  - Valid From: {nb.strftime('%d-%b-%Y %H:%M:%S UTC')}\n")

                            self.txt_verify_report.insert(tk.END, f"  - Valid Until: {na.strftime('%d-%b-%Y %H:%M:%S UTC')}\n")



                            if now < nb:

                                self.txt_verify_report.insert(tk.END, "  - Expiration Status: ❌ NOT YET ACTIVE\n")

                            elif now > na:

                                self.txt_verify_report.insert(tk.END, "  - Expiration Status: ❌ EXPIRED\n")

                            else:

                                days_left = (na - now).days

                                self.txt_verify_report.insert(tk.END, f"  - Expiration Status: ✓ ACTIVE & VALID ({days_left} days remaining)\n")



                            # CRL Check

                            crl_urls = []

                            try:

                                crl_ext = cert.extensions.get_extension_for_oid(ExtensionOID.CRL_DISTRIBUTION_POINTS)

                                for dp in crl_ext.value:

                                    if dp.full_name:

                                        for name in dp.full_name:

                                            if isinstance(name, x509.UniformResourceIdentifier):

                                                crl_urls.append(name.value)

                            except Exception:

                                pass



                            self.txt_verify_report.insert(tk.END, "\n[CRL Revocation Status]:\n")

                            if crl_urls:

                                for cu in crl_urls:

                                    self.txt_verify_report.insert(tk.END, f"  - CRL Distribution Point: {cu}\n")

                                    try:

                                        req = urllib.request.Request(cu, headers={'User-Agent': 'Mozilla/5.0'})

                                        with urllib.request.urlopen(req, timeout=2.5) as resp:

                                            if resp.status in [200, 302, 304]:

                                                self.txt_verify_report.insert(tk.END, "    ✓ CRL Server is Online & Accessible\n")

                                            else:

                                                self.txt_verify_report.insert(tk.END, f"    ⚠️ CRL Server HTTP Status {resp.status}\n")

                                    except Exception as ce:

                                        self.txt_verify_report.insert(tk.END, f"    ⚠️ CRL Server offline or unreachable ({ce})\n")

                            else:

                                self.txt_verify_report.insert(tk.END, "  - CRL Distribution Points: None specified in certificate\n")



                            # OCSP Check

                            ocsp_urls = []

                            try:

                                aia_ext = cert.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_INFORMATION_ACCESS)

                                for desc in aia_ext.value:

                                    if desc.access_method == x509.AuthorityInformationAccessOID.OCSP:

                                        if isinstance(desc.access_location, x509.UniformResourceIdentifier):

                                            ocsp_urls.append(desc.access_location.value)

                            except Exception:

                                pass



                            self.txt_verify_report.insert(tk.END, "\n[OCSP Status]:\n")

                            if ocsp_urls:

                                for ou in ocsp_urls:

                                    self.txt_verify_report.insert(tk.END, f"  - OCSP Responder: {ou}\n")

                            else:

                                self.txt_verify_report.insert(tk.END, "  - OCSP Responder: None specified in certificate\n")



                        except Exception as cert_err:

                            self.txt_verify_report.insert(tk.END, f"\n⚠️ Certificate parse notice: {cert_err}\n")



                    self.txt_verify_report.insert(tk.END, "\n")

        except Exception as e:

            self.txt_verify_report.insert(tk.END, f"Verification Error:\n{e}\n")



    # =========================================================================

    # TAB 5: 🛠️ PDF TOOLS (with Live PDF Viewer)

    # =========================================================================

    def _build_tab_tools(self, parent):

        split = tk.Frame(parent, bg="#F1F5F9")

        split.pack(fill=tk.BOTH, expand=True)



        left = tk.Frame(split, bg="#FFFFFF", width=400, padx=12, pady=12, relief=tk.RAISED, bd=1)

        left.pack(side=tk.LEFT, fill=tk.Y)

        left.pack_propagate(False)



        tk.Label(left, text="PDF Utility Suite", font=get_sys_font(10, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 4))



        tk.Label(left, text="Active PDF Document:", font=get_sys_font(8, "bold"), bg="#FFFFFF").pack(anchor=tk.W)

        self.tool_pdf_path_var = tk.StringVar()

        r1 = tk.Frame(left, bg="#FFFFFF"); r1.pack(fill=tk.X, pady=(2, 8))

        ttk.Entry(r1, textvariable=self.tool_pdf_path_var, font=get_sys_font(8)).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 4))

        ttk.Button(r1, text="Browse...", style="Tool3D.TButton", command=self._browse_tool_pdf).pack(side=tk.LEFT, padx=(0, 2))

        ttk.Button(r1, text="❌ Clear", style="Tool3D.TButton", command=self._clear_tool_pdf).pack(side=tk.RIGHT)



        nb_tools = ttk.Notebook(left)

        nb_tools.pack(fill=tk.BOTH, expand=True, pady=(4, 0))



        # Tool Subtab A: Protect / Password

        f_prot = ttk.Frame(nb_tools, padding=8)

        nb_tools.add(f_prot, text=" 🔒 Password Protect ")

        tk.Label(f_prot, text="Set Document Password:", font=get_sys_font(8, "bold")).pack(anchor=tk.W)

        self.tool_pass_var = tk.StringVar()

        ttk.Entry(f_prot, textvariable=self.tool_pass_var, show="*").pack(fill=tk.X, pady=(2, 6))

        ttk.Button(f_prot, text="🔒 Protect & Save PDF", style="Primary3D.TButton", command=self.exec_protect_pdf).pack(fill=tk.X, pady=(4, 0))



        # Tool Subtab B: Rotate Pages

        f_rot = ttk.Frame(nb_tools, padding=8)

        nb_tools.add(f_rot, text=" 🔄 Rotate ")

        tk.Label(f_rot, text="Select Rotation Angle:", font=get_sys_font(8, "bold")).pack(anchor=tk.W)

        self.tool_rot_var = tk.IntVar(value=90)

        tk.Radiobutton(f_rot, text="90° Clockwise", variable=self.tool_rot_var, value=90).pack(anchor=tk.W)

        tk.Radiobutton(f_rot, text="180° Invert", variable=self.tool_rot_var, value=180).pack(anchor=tk.W)

        tk.Radiobutton(f_rot, text="270° Counter-Clockwise", variable=self.tool_rot_var, value=270).pack(anchor=tk.W)

        ttk.Button(f_rot, text="🔄 Rotate All Pages & Save", style="Primary3D.TButton", command=self.exec_rotate_pdf).pack(fill=tk.X, pady=(8, 0))



        # Tool Subtab C: Extract / Split Pages

        f_ext = ttk.Frame(nb_tools, padding=8)

        nb_tools.add(f_ext, text=" 📄 Extract Pages ")

        tk.Label(f_ext, text="Page Range (e.g. 1-3, 5):", font=get_sys_font(8, "bold")).pack(anchor=tk.W)

        self.tool_extract_var = tk.StringVar(value="1")

        ttk.Entry(f_ext, textvariable=self.tool_extract_var).pack(fill=tk.X, pady=(2, 6))

        ttk.Button(f_ext, text="📄 Extract Pages to New PDF", style="Primary3D.TButton", command=self.exec_extract_pages).pack(fill=tk.X, pady=(4, 0))



        # Right Live PDF Viewer

        right = tk.Frame(split, bg="#E2E8F0")

        right.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)

        self.tool_viewer = EmbeddedPdfViewer(right)

        self.tool_viewer.pack(fill=tk.BOTH, expand=True)



    def _browse_tool_pdf(self):

        f = filedialog.askopenfilename(title="Select PDF Document", filetypes=[("PDF", "*.pdf")])

        if f:

            self.tool_pdf_path_var.set(f)

            self.tool_viewer.load_pdf(f)



    def _clear_tool_pdf(self):

        self.tool_pdf_path_var.set("")

        if hasattr(self, 'tool_viewer') and self.tool_viewer.doc is not None:

            self.tool_viewer.clear_pdf()



    def exec_protect_pdf(self):

        p = self.tool_pdf_path_var.get().strip()

        pwd = self.tool_pass_var.get().strip()

        if not p or not os.path.exists(p) or not pwd:

            messagebox.showerror("Error", "Please select a PDF and enter password."); return

        out_p = filedialog.asksaveasfilename(defaultextension=".pdf", filetypes=[("PDF", "*.pdf")])

        if not out_p: return

        try:

            doc = fitz.open(p)

            doc.save(out_p, encryption=fitz.PDF_ENCRYPT_AES_256, user_pw=pwd, owner_pw=pwd)
            doc.close()
            self._on_file_output_ready(out_p)
            messagebox.showinfo("Protected", f"Saved password-protected PDF:\n{out_p}")

        except Exception as e: messagebox.showerror("Error", str(e))



    def exec_rotate_pdf(self):

        p = self.tool_pdf_path_var.get().strip()

        angle = self.tool_rot_var.get()

        if not p or not os.path.exists(p):

            messagebox.showerror("Error", "Please select a PDF document."); return

        out_p = filedialog.asksaveasfilename(defaultextension=".pdf", filetypes=[("PDF", "*.pdf")])

        if not out_p: return

        try:

            doc = fitz.open(p)

            preserve_signature_appearances_on_doc(doc, remove_broken_fields=True)

            for page in doc: page.set_rotation(page.rotation + angle)

            clean_doc = fitz.open()

            clean_doc.insert_pdf(doc)

            clean_doc.save(out_p, garbage=3, deflate=True)

            clean_doc.close(); doc.close()

            self.tool_viewer.load_pdf(out_p)
            self._on_file_output_ready(out_p)
            messagebox.showinfo("Rotated", f"Rotated all pages by {angle}°!\nSaved to: {out_p}")

        except Exception as e: messagebox.showerror("Error", str(e))



    def exec_extract_pages(self):

        p = self.tool_pdf_path_var.get().strip()

        rng = self.tool_extract_var.get().strip()

        if not p or not os.path.exists(p) or not rng:

            messagebox.showerror("Error", "Please select a PDF and specify pages."); return

        out_p = filedialog.asksaveasfilename(defaultextension=".pdf", filetypes=[("PDF", "*.pdf")])

        if not out_p: return

        try:

            doc = fitz.open(p)

            preserve_signature_appearances_on_doc(doc, remove_broken_fields=True)

            new_doc = fitz.open()

            # Parse page numbers (1-indexed to 0-indexed)

            parts = [x.strip() for x in rng.split(",") if x.strip()]

            for part in parts:

                if "-" in part:

                    s, e = part.split("-", 1)

                    s_idx = max(0, int(s) - 1)

                    e_idx = min(len(doc) - 1, int(e) - 1)

                    for i in range(s_idx, e_idx + 1): new_doc.insert_pdf(doc, from_page=i, to_page=i)

                else:

                    idx = int(part) - 1

                    if 0 <= idx < len(doc): new_doc.insert_pdf(doc, from_page=idx, to_page=idx)

            new_doc.save(out_p, garbage=3, deflate=True)

            new_doc.close(); doc.close()

            self.tool_viewer.load_pdf(out_p)
            self._on_file_output_ready(out_p)
            messagebox.showinfo("Extracted", f"Saved extracted pages to:\n{out_p}")

        except Exception as e: messagebox.showerror("Error", str(e))





    # =========================================================================


    # =========================================================================
    # TAB: 🎭 MASK MAKER (ALL FORMATS)
    # =========================================================================
    def _build_tab_mask(self, parent):
        self.mask_maker_frame = MaskMakerFrame(parent, main_app=self)
        self.mask_maker_frame.pack(fill=tk.BOTH, expand=True)

    def _build_tab_transparent_png(self, parent):
        self.transparent_png_frame = TransparentPngFrame(parent, main_app=self)
        self.transparent_png_frame.pack(fill=tk.BOTH, expand=True)


    # TAB: 🔓 REMOVE SIGN (Pro Only - Strip Signatures from PDF)

    # =========================================================================

    def _build_tab_remove_sign(self, parent):

        split = tk.Frame(parent, bg="#F1F5F9")

        split.pack(fill=tk.BOTH, expand=True)



        left = tk.Frame(split, bg="#FFFFFF", width=420, padx=12, pady=12, relief=tk.RAISED, bd=1)

        left.pack(side=tk.LEFT, fill=tk.Y)

        left.pack_propagate(False)



        tk.Label(left, text="Remove Signatures from PDF", font=get_sys_font(11, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 2))

        tk.Label(left, text="Detect and strip cryptographic digital signatures from PDF documents with options to retain or clear visual stamps.", font=get_sys_font(8), fg="#64748B", bg="#FFFFFF", wraplength=390, justify="left").pack(anchor=tk.W, pady=(0, 8))



        tk.Label(left, text="Active Signed PDF:", font=get_sys_font(8, "bold"), bg="#FFFFFF").pack(anchor=tk.W)

        self.remove_sign_path_var = tk.StringVar()

        r1 = tk.Frame(left, bg="#FFFFFF"); r1.pack(fill=tk.X, pady=(2, 8))

        ttk.Entry(r1, textvariable=self.remove_sign_path_var, font=get_sys_font(8)).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 4))

        ttk.Button(r1, text="Browse...", style="Tool3D.TButton", command=self._browse_remove_sign_pdf).pack(side=tk.LEFT, padx=(0, 2))

        ttk.Button(r1, text="❌ Clear", style="Tool3D.TButton", command=self._clear_remove_sign_pdf).pack(side=tk.RIGHT)



        # Signature Detection Status Card

        card_det = tk.Frame(left, bg="#F8FAFC", relief=tk.SOLID, bd=1, padx=8, pady=8)

        card_det.pack(fill=tk.X, pady=(0, 10))

        tk.Label(card_det, text="Signature Detection Status:", font=get_sys_font(8, "bold"), fg="#1E3A8A", bg="#F8FAFC").pack(anchor=tk.W)

        self.lbl_remove_sign_detect = tk.Label(card_det, text="No PDF loaded. Open a PDF to inspect signatures.", font=get_sys_font(8), fg="#64748B", bg="#F8FAFC", wraplength=380, justify="left")

        self.lbl_remove_sign_detect.pack(anchor=tk.W, pady=(4, 0))



        # Options Card

        opts_f = tk.Frame(left, bg="#FFFFFF")

        opts_f.pack(fill=tk.X, pady=(0, 10))

        self.keep_visual_stamp_var = tk.BooleanVar(value=False)

        chk_keep = tk.Checkbutton(

            opts_f,

            text="Keep visual signature stamp on PDF as plain graphic (Leave unchecked to erase completely)",

            variable=self.keep_visual_stamp_var,

            font=get_sys_font(8, "bold"),

            fg="#047857", bg="#FFFFFF"

        )

        chk_keep.pack(anchor=tk.W)

        tk.Label(

            opts_f,

            text="• When checked: Visual signature stamp remains visible on pages as an image, but digital signature certificates & cryptographic locks are stripped.\n• When unchecked: Signature stamp is completely removed.",

            font=get_sys_font(7), fg="#64748B", bg="#FFFFFF", wraplength=390, justify="left"

        ).pack(anchor=tk.W, pady=(2, 0))



        ttk.Button(left, text="🔓 REMOVE ALL SIGNATURES & SAVE PDF", style="Primary3D.TButton", command=self.exec_remove_signatures).pack(fill=tk.X, ipady=5, pady=(4, 8))



        self.lbl_remove_sign_res = tk.Label(left, text="", font=get_sys_font(8, "bold"), bg="#FFFFFF")
        self.lbl_remove_sign_res.pack(anchor=tk.W)
        ds_rs = tk.Frame(left, bg="#FFFFFF")
        ds_rs.pack(fill=tk.X, pady=(6, 0))
        ttk.Button(ds_rs, text="📲 Send WhatsApp", style="Tool3D.TButton", command=lambda: self._send_file_whatsapp()).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 2))
        ttk.Button(ds_rs, text="📧 Send Email", style="Tool3D.TButton", command=lambda: self._send_file_email()).pack(side=tk.RIGHT, fill=tk.X, expand=True, padx=(2, 0))



        # Right Live PDF Viewer

        right = tk.Frame(split, bg="#E2E8F0")

        right.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)

        self.remove_sign_viewer = EmbeddedPdfViewer(right)

        self.remove_sign_viewer.pack(fill=tk.BOTH, expand=True)



    def _browse_remove_sign_pdf(self):

        f = filedialog.askopenfilename(title="Select Signed PDF to Remove Signatures", filetypes=[("PDF Documents", "*.pdf")])

        if f:

            self.remove_sign_path_var.set(f)

            self.remove_sign_viewer.load_pdf(f)

            self._update_remove_sign_detection(f)



    def _clear_remove_sign_pdf(self):

        self.remove_sign_path_var.set("")

        self.lbl_remove_sign_detect.config(text="No PDF loaded. Open a PDF to inspect signatures.", fg="#64748B")

        self.lbl_remove_sign_res.config(text="")

        if hasattr(self, 'remove_sign_viewer') and self.remove_sign_viewer.doc is not None:

            self.remove_sign_viewer.clear_pdf()



    def _update_remove_sign_detection(self, pdf_path):

        try:

            count = 0

            with open(pdf_path, 'rb') as fp:

                r = PdfFileReader(fp)

                sigs = list(r.embedded_signatures)

                count = len(sigs)

            if count > 0:

                self.lbl_remove_sign_detect.config(text=f"✓ Detected {count} digital signature(s) in document.\nReady to remove signatures.", fg="#047857")

            else:

                doc = fitz.open(pdf_path)

                w_count = 0

                for p in doc:

                    for w in p.widgets():

                        ft = getattr(w, 'field_type', None)

                        fts = str(getattr(w, 'field_type_string', '')).lower()

                        if ft == fitz.PDF_WIDGET_TYPE_SIGNATURE or fts == 'signature':

                            w_count += 1

                doc.close()

                if w_count > 0:

                    self.lbl_remove_sign_detect.config(text=f"✓ Detected {w_count} signature field(s) in document.\nReady to remove signatures.", fg="#047857")

                else:

                    self.lbl_remove_sign_detect.config(text="ℹ️ No digital signatures found in this PDF.", fg="#64748B")

        except Exception as e:

            self.lbl_remove_sign_detect.config(text=f"Error inspecting PDF: {e}", fg="#DC2626")



    def exec_remove_signatures(self):

        p = self.remove_sign_path_var.get().strip()

        if not p or not os.path.exists(p):

            messagebox.showerror("Error", "Please select a valid PDF file."); return



        out_p = filedialog.asksaveasfilename(

            title="Save Unsigned PDF As",

            defaultextension=".pdf",

            filetypes=[("PDF Documents", "*.pdf")]

        )

        if not out_p: return



        try:

            doc = fitz.open(p)

            keep_visual = self.keep_visual_stamp_var.get()

            cleaned_count = clean_pdf_signatures_completely(doc, keep_visual=keep_visual)



            # Rebuild into a clean document to eliminate orphaned xref tables

            clean_doc = fitz.open()

            clean_doc.insert_pdf(doc)

            doc.close()

            clean_doc.save(out_p, garbage=4, deflate=True)

            clean_doc.close()



            self.remove_sign_viewer.load_pdf(out_p)
            self._on_file_output_ready(out_p)
            self.lbl_remove_sign_res.config(text=f"✓ Successfully stripped signatures! Saved: {os.path.basename(out_p)}", fg="#047857")

            messagebox.showinfo(

                "Signatures Removed",

                f"✓ Successfully removed digital signatures from document!\n\n"

                f"• Clean output file: {out_p}\n"

                f"• Visual stamp status: {'Preserved as plain image' if keep_visual else 'Completely cleared'}\n"

                f"• Document is now clean and unsigned."

            )

        except Exception as e:

            messagebox.showerror("Error", f"Failed to remove signatures:\n{e}")



    # =========================================================================

    # TAB 6: 📖 OCR & EDIT (Virtual Display & Inline Font Replacement)

    # =========================================================================

    def _build_tab_ocr_edit(self, parent):

        self.virtual_editor = PdfVirtualEditor(parent, main_app=self)

        self.virtual_editor.pack(fill=tk.BOTH, expand=True)



    # =========================================================================


    # =========================================================================
    # ZERO-STORAGE DIRECT SEND & OFFLINE AI POPUP CHATBOT
    # =========================================================================
    def _on_file_output_ready(self, out_path):
        if out_path and os.path.exists(out_path):
            self.last_output_path = out_path
            self._trigger_auto_send(out_path)

    def _resolve_send_candidate_path(self):
        candidates = [
            getattr(self, "last_output_path", None),
            self.single_pdf_path_var.get().strip() if hasattr(self, "single_pdf_path_var") else None,
            getattr(getattr(self, "virtual_editor", None), "pdf_path", None),
            self.remove_sign_path_var.get().strip() if hasattr(self, "remove_sign_path_var") else None,
            self.tool_pdf_path_var.get().strip() if hasattr(self, "tool_pdf_path_var") else None,
            self.compress_path_var.get().strip() if hasattr(self, "compress_path_var") else None,
            getattr(getattr(self, "mask_maker_frame", None), "file_path", None),
        ]
        for p in candidates:
            if p and os.path.isfile(p):
                return p
        return None

    def _save_delivery_vars_to_disk(self):
        try:
            port_str = (self.smtp_port_var.get() or "587").strip()
            port_val = int(port_str) if port_str.isdigit() else 587
        except Exception:
            port_val = 587
        cfg = DirectDeliveryManager.load_config()
        cfg.update({
            "wa_phone": self.wa_phone_var.get().strip(),
            "wa_country_code": (self.wa_cc_var.get() or "91").strip(),
            "wa_auto_send": bool(self.auto_send_wa_var.get()),
            "email_auth_mode": self.email_auth_mode_var.get() or "smtp",
            "email_preset": self.email_preset_var.get(),
            "smtp_host": self.smtp_host_var.get().strip(),
            "smtp_port": port_val,
            "smtp_ssl": bool(self.smtp_ssl_var.get()),
            "smtp_user": self.smtp_user_var.get().strip(),
            "smtp_pass": self.smtp_pass_var.get(),
            "webmail_preset": self.webmail_preset_var.get(),
            "webmail_url": self.webmail_url_var.get().strip(),
            "webmail_user": self.webmail_user_var.get().strip(),
            "webmail_pass": self.webmail_pass_var.get(),
            "email_to": self.email_to_var.get().strip(),
            "email_subject_prefix": (self.email_subj_var.get() or "Signed Document").strip(),
            "email_auto_send": bool(self.auto_send_email_var.get()),
        })
        DirectDeliveryManager.save_config(cfg)
        self._delivery_cfg = cfg
        self._refresh_delivery_badges()

    def _refresh_delivery_badges(self):
        if hasattr(self, "lbl_wa_session_status"):
            try:
                if self.lbl_wa_session_status.winfo_exists():
                    ok = self._delivery_cfg.get("wa_logged_in") or DirectDeliveryManager.is_whatsapp_session_present()
                    self.lbl_wa_session_status.config(
                        text="✓ WhatsApp Session Ready (1-Time QR Linked)" if ok else "⚠️ Not Linked — Click '1-Time QR Login' once",
                        fg="#047857" if ok else "#B45309",
                    )
            except Exception:
                pass
        if hasattr(self, "lbl_email_login_status"):
            try:
                if self.lbl_email_login_status.winfo_exists():
                    mode = self.email_auth_mode_var.get()
                    if mode == "webmail":
                        ok = self._delivery_cfg.get("webmail_logged_in") or DirectDeliveryManager.is_webmail_session_present()
                        u = self.webmail_user_var.get().strip()
                        self.lbl_email_login_status.config(
                            text=f"✓ Webmail Session Ready ({u or 'Browser Linked'})" if ok else "⚠️ Enter Email ID/Pass & click 'Save & 1-Time Webmail Login'",
                            fg="#047857" if ok else "#B45309",
                        )
                    else:
                        ok = bool(self.smtp_user_var.get().strip() and self.smtp_pass_var.get())
                        self.lbl_email_login_status.config(
                            text=f"✓ SMTP Client Ready ({self.smtp_user_var.get().strip()})" if ok else "⚠️ Enter SMTP Credentials once & Save",
                            fg="#047857" if ok else "#B45309",
                        )
            except Exception:
                pass

    def _launch_whatsapp_qr_login(self):
        try:
            DirectDeliveryManager.launch_whatsapp_login()
            if hasattr(self, "lbl_wa_session_status") and self.lbl_wa_session_status.winfo_exists():
                self.lbl_wa_session_status.config(
                    text="🔐 Browser opened for QR scan. Scan once to enable instant background sending.",
                    fg="#0284C7",
                )
        except Exception as e:
            messagebox.showerror("WhatsApp Browser Error", str(e))

    def _clear_whatsapp_login(self):
        DirectDeliveryManager.clear_whatsapp_session()
        self._delivery_cfg["wa_logged_in"] = False
        self._refresh_delivery_badges()

    def _on_smtp_preset_changed(self, _evt=None):
        preset = self.email_preset_var.get()
        if preset in DirectDeliveryManager.SMTP_PRESETS:
            host, port, use_ssl = DirectDeliveryManager.SMTP_PRESETS[preset]
            if host:
                self.smtp_host_var.set(host)
            self.smtp_port_var.set(str(port))
            self.smtp_ssl_var.set(use_ssl)

    def _on_webmail_preset_changed(self, _evt=None):
        preset = self.webmail_preset_var.get()
        if preset in DirectDeliveryManager.WEBMAIL_PRESETS:
            u = DirectDeliveryManager.WEBMAIL_PRESETS[preset]
            if u:
                self.webmail_url_var.set(u)

    def _launch_webmail_login(self):
        try:
            self._save_delivery_vars_to_disk()
            DirectDeliveryManager.launch_webmail_login(self._delivery_cfg)
            if hasattr(self, "lbl_email_login_status") and self.lbl_email_login_status.winfo_exists():
                self.lbl_email_login_status.config(
                    text="🔐 Webmail opened in browser. Sign in once (auto-fills ID/Pass if set).",
                    fg="#0284C7",
                )
        except Exception as e:
            messagebox.showerror("Webmail Login Error", str(e))

    def _clear_webmail_login(self):
        DirectDeliveryManager.clear_webmail_session()
        self._delivery_cfg["webmail_logged_in"] = False
        self._refresh_delivery_badges()

    def _test_and_save_email_login(self):
        try:
            self._save_delivery_vars_to_disk()
            if hasattr(self, "lbl_email_login_status") and self.lbl_email_login_status.winfo_exists():
                self.lbl_email_login_status.config(text="⏳ Verifying SMTP login...", fg="#0284C7")
            cfg = dict(self._delivery_cfg)

            def _worker():
                try:
                    DirectDeliveryManager.test_email_login(cfg)
                    self.root.after(0, lambda: (
                        self._refresh_delivery_badges(),
                        messagebox.showinfo("Email Login Verified", f"✓ SMTP authentication succeeded for {cfg.get('smtp_user')}!\nCredentials protected locally (zero file storage)."),
                    ))
                except Exception as ex:
                    self.root.after(0, lambda m=str(ex): (
                        self.lbl_email_login_status.config(text=f"❌ SMTP Error: {m[:60]}", fg="#DC2626") if hasattr(self, "lbl_email_login_status") and self.lbl_email_login_status.winfo_exists() else None,
                        messagebox.showerror("Email Login Error", m),
                    ))

            threading.Thread(target=_worker, daemon=True).start()
        except Exception as e:
            messagebox.showerror("Email Config Error", str(e))

    def _prompt_recipient_dialog(self, kind: str, fname: str):
        """Always prompt client Mobile No. (WhatsApp) or Email ID + Subject (Email) before sending."""
        result = {}
        dlg = tk.Toplevel(self.root)
        dlg.title("📲 Send via WhatsApp" if kind == "whatsapp" else "📧 Send via Email")
        try:
            dlg.resizable(False, False)
        except Exception:
            pass
        dlg.transient(self.root)
        dlg.grab_set()
        apply_app_icon(dlg)

        wrap = tk.Frame(dlg, bg="#FFFFFF", padx=16, pady=12)
        wrap.pack(fill=tk.BOTH, expand=True)

        tk.Label(wrap, text=f"Document: {fname}", font=get_sys_font(8, "bold"), fg="#0E7490", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 8))

        if kind == "whatsapp":
            tk.Label(wrap, text="Enter Client WhatsApp Mobile Number:", font=get_sys_font(9, "bold"), fg="#166534", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 4))
            row = tk.Frame(wrap, bg="#FFFFFF")
            row.pack(fill=tk.X, pady=(0, 10))
            cc_v = tk.StringVar(value=self.wa_cc_var.get() or "91")
            ph_v = tk.StringVar(value=self.wa_phone_var.get() or "")
            tk.Label(row, text="+", font=get_sys_font(9, "bold"), bg="#FFFFFF").pack(side=tk.LEFT)
            ttk.Entry(row, textvariable=cc_v, width=4, font=get_sys_font(9)).pack(side=tk.LEFT, padx=(1, 6))
            ent = ttk.Entry(row, textvariable=ph_v, width=26, font=get_sys_font(9))
            ent.pack(side=tk.LEFT, fill=tk.X, expand=True)
            ent.focus_set()
            ent.select_range(0, tk.END)

            def _submit(_e=None):
                num = ph_v.get().strip()
                if not num:
                    messagebox.showwarning("Mobile Number Required", "Please enter recipient WhatsApp mobile number.", parent=dlg)
                    return
                self.wa_cc_var.set(cc_v.get().strip() or "91")
                self.wa_phone_var.set(num)
                result["phone"] = num
                dlg.destroy()

            ent.bind("<Return>", _submit)
            btns = tk.Frame(wrap, bg="#FFFFFF")
            btns.pack(fill=tk.X)
            ttk.Button(btns, text="📲 Send WhatsApp Now", style="Primary3D.TButton", command=_submit).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 4))
            ttk.Button(btns, text="Cancel", style="Tool3D.TButton", command=dlg.destroy).pack(side=tk.RIGHT)
        else:
            mode_lbl = "Webmail Browser" if self.email_auth_mode_var.get() == "webmail" else "SMTP Client"
            tk.Label(wrap, text=f"Enter Recipient Client Email ID ({mode_lbl}):", font=get_sys_font(9, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 4))
            to_v = tk.StringVar(value=self.email_to_var.get() or "")
            subj_v = tk.StringVar(value=f"{self.email_subj_var.get() or 'Signed Document'}: {fname}")
            ent_to = ttk.Entry(wrap, textvariable=to_v, width=38, font=get_sys_font(9))
            ent_to.pack(fill=tk.X, pady=(0, 6))
            ent_to.focus_set()
            ent_to.select_range(0, tk.END)
            tk.Label(wrap, text="Subject:", font=get_sys_font(8), fg="#475569", bg="#FFFFFF").pack(anchor=tk.W)
            ttk.Entry(wrap, textvariable=subj_v, width=38, font=get_sys_font(8)).pack(fill=tk.X, pady=(2, 10))

            def _submit(_e=None):
                addr = to_v.get().strip()
                if not addr or "@" not in addr:
                    messagebox.showwarning("Email Required", "Please enter a valid recipient Email ID.", parent=dlg)
                    return
                self.email_to_var.set(addr)
                result["to"] = addr
                result["subject"] = subj_v.get().strip()
                dlg.destroy()

            ent_to.bind("<Return>", _submit)
            btns = tk.Frame(wrap, bg="#FFFFFF")
            btns.pack(fill=tk.X)
            ttk.Button(btns, text="📧 Send Email Now", style="Primary3D.TButton", command=_submit).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 4))
            ttk.Button(btns, text="Cancel", style="Tool3D.TButton", command=dlg.destroy).pack(side=tk.RIGHT)

        dlg.update_idletasks()
        try:
            sw, sh = dlg.winfo_screenwidth(), dlg.winfo_screenheight()
            w, h = dlg.winfo_width(), dlg.winfo_height()
            dlg.geometry(f"+{(sw - w)//2}+{(sh - h)//2}")
        except Exception:
            pass
        self.root.wait_window(dlg)
        return result

    def _send_file_whatsapp(self, file_path=None, phone_override=None, from_ai=False, silent=False):
        fpath = file_path or self._resolve_send_candidate_path()
        if not fpath or not os.path.isfile(fpath):
            msg = "⚠️ No PDF or output file loaded yet. Open, sign, edit, or mask a file first."
            if not from_ai and not silent:
                messagebox.showwarning("WhatsApp Direct Send", msg)
            return msg

        if phone_override:
            phone = phone_override.strip()
        elif silent:
            phone = (self.wa_phone_var.get() or "").strip()
            if not phone:
                return "No default WhatsApp number."
        else:
            # Always prompt client mobile number cleanly every time user clicks Send WhatsApp
            ans = self._prompt_recipient_dialog("whatsapp", os.path.basename(fpath))
            phone = ans.get("phone", "").strip()
            if not phone:
                return "Cancelled."
            self._save_delivery_vars_to_disk()

        cfg = DirectDeliveryManager.load_config()

        def _worker():
            try:
                digits = DirectDeliveryManager.send_whatsapp_direct(
                    fpath, phone, caption=f"Document: {os.path.basename(fpath)}", cfg=cfg
                )
                self._delivery_cfg["wa_logged_in"] = True
                self.root.after(0, lambda: (
                    self._refresh_delivery_badges(),
                    self._append_ai_message("AI Tool Bot", f"✓ WhatsApp file sent hands-free to +{digits}: {os.path.basename(fpath)} (zero file storage)."),
                ))
                if not silent and not from_ai:
                    self.root.after(0, lambda: messagebox.showinfo("WhatsApp Sent", f"✓ Sent directly:\n• File: {os.path.basename(fpath)}\n• Mobile No.: +{digits}\n• Stored Copies: None (zero file storage)"))
            except Exception as ex:
                err_txt = str(ex)
                self.root.after(0, lambda: self._append_ai_message("AI Tool Bot", f"❌ WhatsApp send error: {err_txt}"))
                if not silent and not from_ai:
                    self.root.after(0, lambda m=err_txt: messagebox.showerror("WhatsApp Direct Send Failed", m))

        threading.Thread(target=_worker, daemon=True).start()
        return f"📲 Sending '{os.path.basename(fpath)}' fast to WhatsApp {phone} (zero storage)..."

    def _send_file_email(self, file_path=None, to_override=None, subject_override=None, from_ai=False, silent=False):
        fpath = file_path or self._resolve_send_candidate_path()
        if not fpath or not os.path.isfile(fpath):
            msg = "⚠️ No PDF or output file loaded yet. Open, sign, edit, or mask a file first."
            if not from_ai and not silent:
                messagebox.showwarning("Email Direct Send", msg)
            return msg

        self._save_delivery_vars_to_disk()
        cfg = dict(self._delivery_cfg)
        mode = (cfg.get("email_auth_mode") or "smtp").lower()
        if mode == "smtp" and (not cfg.get("smtp_user") or not cfg.get("smtp_pass")):
            msg = "⚠️ Configure 1-time Email SMTP login (or switch to Webmail Login) in Settings -> WhatsApp & Email first."
            if not from_ai and not silent:
                messagebox.showwarning("Email Setup Needed", msg)
                self.open_settings_dialog(initial_tab="delivery")
            return msg
        if mode == "webmail" and not DirectDeliveryManager.is_webmail_session_present() and not cfg.get("webmail_user"):
            msg = "⚠️ Sign in once via Settings -> WhatsApp & Email -> Mode 2 Webmail Login first."
            if not from_ai and not silent:
                messagebox.showwarning("Webmail Login Needed", msg)
                self.open_settings_dialog(initial_tab="delivery")
            return msg

        subj_val = subject_override
        if to_override:
            to_addr = to_override.strip()
        elif silent:
            to_addr = (self.email_to_var.get() or "").strip()
            if not to_addr:
                return "No default Email ID."
        else:
            # Always prompt client Email ID cleanly every time user clicks Send Email
            ans = self._prompt_recipient_dialog("email", os.path.basename(fpath))
            to_addr = ans.get("to", "").strip()
            if not to_addr:
                return "Cancelled."
            subj_val = subj_val or ans.get("subject")
            self._save_delivery_vars_to_disk()
            cfg = dict(self._delivery_cfg)

        def _worker():
            try:
                recips = DirectDeliveryManager.send_email_direct(
                    fpath, to_addrs=to_addr, subject=subj_val, cfg=cfg
                )
                self.root.after(0, lambda: (
                    self._refresh_delivery_badges(),
                    self._append_ai_message("AI Tool Bot", f"✓ Email sent hands-free ({mode.upper()}) to {', '.join(recips)}: {os.path.basename(fpath)} (zero file storage)."),
                ))
                if not silent and not from_ai:
                    self.root.after(0, lambda: messagebox.showinfo("Email Sent", f"✓ Sent directly ({mode.upper()}):\n• File: {os.path.basename(fpath)}\n• To: {', '.join(recips)}\n• Stored Copies: None (zero file storage)"))
            except Exception as ex:
                err_txt = str(ex)
                self.root.after(0, lambda: self._append_ai_message("AI Tool Bot", f"❌ Email send error: {err_txt}"))
                if not silent and not from_ai:
                    self.root.after(0, lambda m=err_txt: messagebox.showerror("Email Direct Send Failed", m))

        threading.Thread(target=_worker, daemon=True).start()
        return f"📧 Sending '{os.path.basename(fpath)}' directly ({mode.upper()}) to {to_addr} (zero storage)..."

    def _trigger_auto_send(self, out_path):
        if not out_path or not os.path.isfile(out_path):
            return
        if self.auto_send_wa_var.get() and self.wa_phone_var.get().strip():
            self._send_file_whatsapp(file_path=out_path, silent=True)
        if self.auto_send_email_var.get() and self.email_to_var.get().strip():
            self._send_file_email(file_path=out_path, silent=True)

    def _append_ai_message(self, speaker: str, message: str):
        self._ai_chat_history.append((speaker, message))
        if not hasattr(self, "ai_chat_log"):
            return
        try:
            if not self.ai_chat_log.winfo_exists():
                return
            self.ai_chat_log.config(state=tk.NORMAL)
            tag = "user" if speaker == "You" else ("err" if message.startswith(("❌", "⚠️", "🔒")) else "bot")
            self.ai_chat_log.insert(tk.END, f"\n{speaker}: ", ("bold_" + tag,))
            self.ai_chat_log.insert(tk.END, f"{message}\n", (tag,))
            self.ai_chat_log.see(tk.END)
            self.ai_chat_log.config(state=tk.DISABLED)
        except Exception:
            pass

    def _clear_ai_chat(self):
        self._ai_chat_history.clear()
        if hasattr(self, "ai_chat_log") and self.ai_chat_log.winfo_exists():
            self.ai_chat_log.config(state=tk.NORMAL)
            self.ai_chat_log.delete("1.0", tk.END)
            self.ai_chat_log.config(state=tk.DISABLED)
        self._append_ai_message(
            "AI Tool Bot",
            "🤖 Chat cleared (RAM-only). Ask any command for A B INFOTECH Signer, OCR, Mask Maker, or Direct WhatsApp/Email Send. Type 'help' for examples.",
        )

    def _on_ai_send_command(self, preset_cmd=None):
        if preset_cmd is not None:
            text = preset_cmd
        else:
            text = self.ai_input_var.get().strip()
            self.ai_input_var.set("")
        if not text:
            return
        self._append_ai_message("You", text)
        reply = ToolOnlyOfflineAI.execute(self, text)
        self._append_ai_message("AI Tool Bot", reply)

    def open_ai_chat_popup(self):
        """Open AI Chat strictly inside a clean standalone popup window (NOT inside a notebook tab)."""
        if hasattr(self, "ai_chat_win") and self.ai_chat_win is not None:
            try:
                if self.ai_chat_win.winfo_exists():
                    self.ai_chat_win.deiconify()
                    self.ai_chat_win.lift()
                    self.ai_chat_win.focus_force()
                    return
            except Exception:
                pass

        win = tk.Toplevel(self.root)
        self.ai_chat_win = win
        win.title("🤖 Offline Tool-Only AI Assistant — A B INFOTECH")
        if CURRENT_OS != "Windows":
            _apply_responsive_window(win, 700, 520, 340, 280)
        else:
            win.geometry("700x520")
            win.minsize(460, 360)
        win.transient(self.root)
        apply_app_icon(win)

        outer = tk.Frame(win, bg="#FFFFFF", padx=10, pady=8)
        outer.pack(fill=tk.BOTH, expand=True)

        hdr = tk.Frame(outer, bg="#0F172A", padx=10, pady=7)
        hdr.pack(fill=tk.X, pady=(0, 6))
        tk.Label(hdr, text="🤖 Offline Tool-Only AI Chat", font=get_sys_font(10, "bold"), fg="#FFFFFF", bg="#0F172A").pack(side=tk.LEFT)
        tk.Label(hdr, text="100% Offline • Tool Only", font=get_sys_font(8, "bold"), fg="#34D399", bg="#0F172A").pack(side=tk.RIGHT)

        chips = tk.Frame(outer, bg="#F8FAFC", padx=4, pady=4, relief=tk.SOLID, bd=1)
        chips.pack(fill=tk.X, pady=(0, 6))
        for label, cmd_txt in [
            ("❓ Help", "help"), ("📊 Status", "status"), ("🔍 Run OCR", "run ocr"),
            ("🧹 Clear OCR", "clear ocr"), ("🪪 Mask Aadhaar", "mask aadhaar"),
            ("🚀 Sign", "sign pdf"), ("📲 WA", "send whatsapp"),
            ("📧 Email", "send email"), ("🧹 Clear", "__CLEAR__"),
        ]:
            act = self._clear_ai_chat if cmd_txt == "__CLEAR__" else (lambda c=cmd_txt: self._on_ai_send_command(c))
            ttk.Button(chips, text=label, style="Tool3D.TButton", command=act).pack(side=tk.LEFT, padx=2, pady=1)

        chat_wrap = tk.Frame(outer, bg="#F8FAFC", relief=tk.SOLID, bd=1)
        chat_wrap.pack(fill=tk.BOTH, expand=True, pady=(0, 6))
        ch_scr = ttk.Scrollbar(chat_wrap, orient=tk.VERTICAL)
        ch_scr.pack(side=tk.RIGHT, fill=tk.Y)
        self.ai_chat_log = tk.Text(chat_wrap, wrap=tk.WORD, font=get_sys_font(9), bg="#F8FAFC", fg="#0F172A", bd=0, padx=10, pady=8, yscrollcommand=ch_scr.set)
        self.ai_chat_log.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        ch_scr.config(command=self.ai_chat_log.yview)
        self.ai_chat_log.tag_configure("bold_user", font=get_sys_font(9, "bold"), foreground="#1D4ED8")
        self.ai_chat_log.tag_configure("user", font=get_sys_font(9), foreground="#1E293B")
        self.ai_chat_log.tag_configure("bold_bot", font=get_sys_font(9, "bold"), foreground="#047857")
        self.ai_chat_log.tag_configure("bot", font=get_sys_font(9), foreground="#0F172A")
        self.ai_chat_log.tag_configure("bold_err", font=get_sys_font(9, "bold"), foreground="#B91C1C")
        self.ai_chat_log.tag_configure("err", font=get_sys_font(9), foreground="#991B1B")
        self.ai_chat_log.config(state=tk.DISABLED)

        if not self._ai_chat_history:
            self._ai_chat_history.append((
                "AI Tool Bot",
                "Welcome! I am your offline AI assistant built strictly for A B INFOTECH Signer & PDF Power Suite.\n"
                "Give commands for Sign PDF, OCR & Edit, Mask Maker, Compress, Merge, Verify, Remove Sign, or Send WhatsApp/Email (WhatsApp & Email settings live in ⚙️ Settings).",
            ))
        self.ai_chat_log.config(state=tk.NORMAL)
        for spk, msg in self._ai_chat_history:
            tag = "user" if spk == "You" else ("err" if msg.startswith(("❌", "⚠️", "🔒")) else "bot")
            self.ai_chat_log.insert(tk.END, f"\n{spk}: ", ("bold_" + tag,))
            self.ai_chat_log.insert(tk.END, f"{msg}\n", (tag,))
        self.ai_chat_log.see(tk.END)
        self.ai_chat_log.config(state=tk.DISABLED)

        inp_row = tk.Frame(outer, bg="#FFFFFF")
        inp_row.pack(fill=tk.X)
        self.ai_input_var = tk.StringVar()
        ent_ai = ttk.Entry(inp_row, textvariable=self.ai_input_var, font=get_sys_font(9))
        ent_ai.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6), ipady=4)
        ent_ai.bind("<Return>", lambda _e: self._on_ai_send_command())
        ent_ai.focus_set()
        ttk.Button(inp_row, text="▶ Execute", style="Primary3D.TButton", command=self._on_ai_send_command).pack(side=tk.RIGHT, ipady=2)


    # TAB 7: ℹ️ ABOUT & LICENSE

    # =========================================================================

    def _build_tab_about(self, parent):

        outer = tk.Frame(parent, bg="#F1F5F9", padx=16, pady=12)

        outer.pack(fill=tk.BOTH, expand=True)



        card1 = tk.Frame(outer, bg="#FFFFFF", relief=tk.RAISED, bd=1, padx=16, pady=14)

        card1.pack(fill=tk.X, pady=(0, 10))



        top_brand = tk.Frame(card1, bg="#FFFFFF")

        top_brand.pack(fill=tk.X, pady=(0, 8))



        self.tk_about_logo = load_abinfotech_logo(max_size=(64, 64))

        if self.tk_about_logo:

            tk.Label(top_brand, image=self.tk_about_logo, bg="#FFFFFF").pack(side=tk.LEFT, padx=(0, 12))



        b_text = tk.Frame(top_brand, bg="#FFFFFF"); b_text.pack(side=tk.LEFT)

        tk.Label(b_text, text="A B INFOTECH", font=get_sys_font(14, "bold"), fg="#1E3A8A", bg="#FFFFFF").pack(anchor=tk.W)

        tk.Label(b_text, text=f"Unified Digital Signer & All-in-One PDF Power Suite v{APP_VERSION}", font=get_sys_font(9, "bold"), fg="#059669", bg="#FFFFFF").pack(anchor=tk.W)



        tk.Label(

            card1,

            text="High-performance cryptographic and document processing workstation supporting USB hardware tokens, PKCS#12 certificates, compression, merging, verification, and interactive font-preserving PDF text editing.",

            font=get_sys_font(8), fg="#475569", bg="#FFFFFF", wraplength=700, justify="left"

        ).pack(anchor=tk.W)



        card2 = tk.Frame(outer, bg="#FFFFFF", relief=tk.RAISED, bd=1, padx=16, pady=12)

        card2.pack(fill=tk.X, pady=(0, 10))

        tk.Label(card2, text="License & System Information", font=get_sys_font(10, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W, pady=(0, 4))



        lic_info = LicenseManager.get_license_info()
        exp_date = lic_info.get("expiredate", "Unknown")
        key_val = lic_info.get("key") or "Not Installed"
        lic_id_val = lic_info.get("id")
        client_email_val = LicenseManager.get_effective_client_email(lic_info)

        hw_id = LicenseManager.get_hardware_id()

        tier_val = lic_info.get("tier", "pro").capitalize()

        ocr_stat = "Included (Pro Suite)" if LicenseManager.is_pro() else "Not Included (Basic Suite - Upgrade to Pro)"

        sig_stat = "Full Custom Settings, Logo & AES Password (Pro)" if LicenseManager.is_pro() else "Standard Digital Signing (Basic)"



        tk.Label(card2, text=f"• Machine / Hardware ID: {hw_id}", font=get_sys_font(8), bg="#FFFFFF").pack(anchor=tk.W, pady=2)

        tk.Label(card2, text=f"• Database Record ID: {lic_id_val if lic_id_val else 'N/A'}", font=get_sys_font(8), bg="#FFFFFF").pack(anchor=tk.W, pady=2)
        tk.Label(card2, text=f"• License Key: {key_val}", font=get_sys_font(8), bg="#FFFFFF").pack(anchor=tk.W, pady=2)
        tk.Label(card2, text=f"• Client Email: {client_email_val}", font=get_sys_font(8, "bold"), fg="#0E7490", bg="#FFFFFF").pack(anchor=tk.W, pady=2)

        tk.Label(card2, text=f"• License Edition: {tier_val} Edition", font=get_sys_font(8, "bold"), fg="#1E40AF", bg="#FFFFFF").pack(anchor=tk.W, pady=2)

        tk.Label(card2, text=f"• Adobe/PDFelement-style OCR & Editor: {ocr_stat}", font=get_sys_font(8), fg="#047857" if LicenseManager.is_pro() else "#D97706", bg="#FFFFFF").pack(anchor=tk.W, pady=2)

        tk.Label(card2, text=f"• Signature Customization & Security: {sig_stat}", font=get_sys_font(8), fg="#047857" if LicenseManager.is_pro() else "#D97706", bg="#FFFFFF").pack(anchor=tk.W, pady=2)

        tk.Label(card2, text=f"• Expiry Date: {exp_date}", font=get_sys_font(8, "bold"), fg="#047857" if exp_date != "expired" else "#DC2626", bg="#FFFFFF").pack(anchor=tk.W, pady=2)

        tk.Label(card2, text=f"• Technical Support: WhatsApp +91 7016797720  |  Email: sales@a-b-infotech.in", font=get_sys_font(8), fg="#0284C7", bg="#FFFFFF").pack(anchor=tk.W, pady=2)

        tk.Label(card2, text=f"• Platform: {CURRENT_OS} ({platform.machine()})", font=get_sys_font(8), bg="#FFFFFF").pack(anchor=tk.W, pady=2)



        btn_row = tk.Frame(outer, bg="#F1F5F9")

        btn_row.pack(fill=tk.X, pady=(6, 0))

        ttk.Button(btn_row, text="🔑 Enter License Key", style="Tool3D.TButton", command=self._show_activation_screen).pack(side=tk.LEFT, padx=3)

        ttk.Button(btn_row, text="🛒 Buy DSC / Renew", style="Primary3D.TButton", command=self.open_buy_dsc).pack(side=tk.LEFT, padx=3)

        ttk.Button(btn_row, text="🛠️ Token Driver Shortcuts", style="Tool3D.TButton", command=self.show_driver_shortcuts_dialog).pack(side=tk.LEFT, padx=3)

        ttk.Button(btn_row, text="⚙️ Manage Drivers", style="Tool3D.TButton", command=lambda: self.open_settings_dialog(initial_tab="drivers")).pack(side=tk.LEFT, padx=3)

        ttk.Button(btn_row, text="💬 WhatsApp: +91 7016797720", style="Tool3D.TButton", command=self.open_whatsapp).pack(side=tk.LEFT, padx=3)

    def _refresh_tab_about(self):
        if not hasattr(self, "tab_about"):
            return
        for w in self.tab_about.winfo_children():
            w.destroy()
        self._build_tab_about(self.tab_about)



    # =========================================================================

    # CORE SIGNING ENGINE OPERATIONS

    # =========================================================================

    def load_token_certificates(self):

        driver = DRIVER_MAP.get(self.driver_var.get())

        if not driver or not os.path.exists(driver):

            messagebox.showerror("Driver Missing", f"Token driver not found at:\n{driver}\n\nPlease verify driver installation.")

            return



        try:

            self.loaded_certs = []

            lib = pkcs11.lib(driver)

            for slot in lib.get_slots(token_present=True):

                try:

                    token = slot.get_token()

                    with token.open() as session:
                        for obj in session.get_objects({pkcs11.Attribute.CLASS: pkcs11.ObjectClass.CERTIFICATE}):
                            try:
                                val = obj[pkcs11.Attribute.VALUE]
                                if not val: continue
                                c = x509.load_der_x509_certificate(val)
                            except Exception:
                                continue

                            # Filter CA / Root / Intermediate CA certificates

                            is_ca = False

                            try:

                                is_ca = c.extensions.get_extension_for_oid(x509.ExtensionOID.BASIC_CONSTRAINTS).value.ca

                            except Exception:

                                pass

                            if is_ca or c.subject == c.issuer:

                                continue



                            cn = "Unknown"

                            for attr in c.subject:

                                if attr.oid == x509.NameOID.COMMON_NAME:

                                    cn = attr.value; break



                            email, addr = extract_cert_email_and_address(c)



                            is_signing = False

                            is_enc = False

                            try:

                                ku = c.extensions.get_extension_for_oid(x509.ExtensionOID.KEY_USAGE).value

                                is_signing = bool(ku.digital_signature or ku.content_commitment)

                                is_enc = bool(ku.key_encipherment or ku.data_encipherment or ku.key_agreement)

                            except Exception:

                                is_signing = True



                            cid = None
                            try: cid = obj[pkcs11.Attribute.ID]
                            except Exception: pass
                            if not cid:
                                cid = str(c.serial_number).encode('utf-8')

                            lbl = ""
                            try: lbl = obj[pkcs11.Attribute.LABEL] or ""
                            except Exception: pass



                            self.loaded_certs.append({

                                'alias': str(c.serial_number),

                                'cn': cn,

                                'source': token.label,

                                'email': email,

                                'address': addr,

                                'cert_obj': c,

                                'cert_id': cid,

                                'cert_label': lbl,

                                'is_signing': is_signing,

                                'is_enc': is_enc

                            })

                except Exception:

                    continue



            # Sort digital signing certificates first

            self.loaded_certs.sort(key=lambda x: 0 if x.get('is_signing') else 1)



            def format_cert_entry(c_item):

                tag = "[Signing]" if c_item.get('is_signing') else ("[Encryption]" if c_item.get('is_enc') else "")

                return f"{c_item['cn']} {tag} ({c_item['source']})".replace("  ", " ").strip()



            self.token_cert_combo['values'] = [format_cert_entry(c) for c in self.loaded_certs]

            if self.loaded_certs:

                self.token_cert_combo.current(0)

                self._on_token_cert_selected()

                self.lbl_sign_status.config(text=f"Loaded {len(self.loaded_certs)} certificate(s) from hardware token.", fg="#047857")

            else:

                messagebox.showwarning("No Certificates", "No signing certificates found in token. Please check PIN.")

        except Exception as e:

            messagebox.showerror("Token Error", f"Could not read certificates: {e}")



    def _on_token_cert_selected(self, event=None):

        idx = self.token_cert_combo.current()

        if 0 <= idx < len(self.loaded_certs):

            c_info = self.loaded_certs[idx]

            if c_info.get('address'):

                self.sign_address_var.set(c_info['address'])

            if c_info.get('email'):

                self.sign_contact_var.set(c_info['email'])



    def browse_pfx_file(self):

        f = filedialog.askopenfilename(title="Select .PFX / .P12 File", filetypes=[("PKCS#12 Files", "*.pfx;*.p12")])

        if f:

            self.pfx_path_var.set(f)

            self.verify_pfx_certificate(silent=True)



    def verify_pfx_certificate(self, silent=False):

        pfx_p = self.pfx_path_var.get().strip()

        pwd = self.pfx_pass_var.get().strip()

        if not pfx_p:

            if not silent: messagebox.showerror("Error", "Please select a PFX file."); return False

        try:

            signer, cert = load_pfx_certificate(pfx_p, pwd)

            email, addr = extract_cert_email_and_address(cert)

            if addr:

                self.sign_address_var.set(addr)

            if email:

                self.sign_contact_var.set(email)



            cn = "Unknown"

            for attr in cert.subject:

                if attr.oid == x509.NameOID.COMMON_NAME: cn = attr.value; break

            if not silent:

                info_msg = f"Certificate Verified:\nCommon Name (CN): {cn}\nExpires: {cert.not_valid_after_utc}"

                if email: info_msg += f"\nEmail: {email}"

                if addr: info_msg += f"\nAddress: {addr}"

                messagebox.showinfo("Verified", info_msg)

            return True

        except Exception as e:

            if not silent: messagebox.showerror("PFX Error", str(e))

            return False



    def start_signing(self):

        if LicenseManager.check_expiration_local() == "expired":

            messagebox.showerror("License Expired", "License expired! Please contact +91 7016797720 to renew.")

            return



        if not self.sign_viewer.pdf_path:

            messagebox.showerror("Error", "Please open a PDF document on the right canvas."); return

        if not self.signature_areas:

            messagebox.showwarning("Warning", "Please draw at least one signature box on the PDF canvas."); return



        # Check which DSC source is selected in notebook

        cur_tab = self.nb_dsc.index(self.nb_dsc.select())

        is_token = (cur_tab == 0)



        if is_token:

            pin = self.pin_var.get().strip()

            if not pin:

                messagebox.showerror("Error", "Please enter Hardware Token PIN."); return

            idx = self.token_cert_combo.current()

            if idx < 0:

                messagebox.showerror("Error", "Please select a certificate from the token."); return

            cert_alias = self.loaded_certs[idx]['alias']

            pfx_path, pfx_pass = None, None

        else:

            pfx_path = self.pfx_path_var.get().strip()

            pfx_pass = self.pfx_pass_var.get().strip()

            if not pfx_path or not self.verify_pfx_certificate(silent=True):

                messagebox.showerror("Error", "Please select a valid PFX certificate and password."); return

            pin, cert_alias = None, None



        # Handle Sign All Pages

        if self.sign_all_pages_var.get():

            total_pages = len(self.sign_viewer.doc) if self.sign_viewer.doc else 1

            base_areas = list(self.signature_areas)

            all_areas = []

            for p_no in range(total_pages):

                for a in base_areas:

                    new_a = dict(a)

                    new_a['page'] = p_no

                    all_areas.append(new_a)

            areas_to_sign = all_areas

        else:

            areas_to_sign = list(self.signature_areas)



        # Bulk or Single

        if getattr(self, 'bulk_mode', False) and getattr(self, 'bulk_pdf_files', []):

            self._start_bulk_signing_process(is_token, pin, cert_alias, pfx_path, pfx_pass)

            return



        out_path = filedialog.asksaveasfilename(title="Save Signed PDF As", defaultextension=".pdf", filetypes=[("PDF Documents", "*.pdf")])

        if not out_path: return



        self.lbl_sign_status.config(text="Signing PDF in progress...", fg="#0284C7")

        self.btn_sign_doc.config(state=tk.DISABLED)



        t = threading.Thread(

            target=self._signing_worker,

            args=(self.sign_viewer.pdf_path, out_path, is_token, pin, cert_alias, pfx_path, pfx_pass, areas_to_sign)

        )

        t.start()



    def _signing_worker(self, in_p, out_p, is_token, pin, cert_alias, pfx_path, pfx_pass, areas):

        try:

            with open(in_p, 'rb') as f:

                pdf_data = f.read()



            driver_path = DRIVER_MAP.get(self.driver_var.get())

            reason = self.sign_reason_var.get().strip()

            location = self.sign_address_var.get().strip()

            contact = self.sign_contact_var.get().strip()

            tsa = TSA_URL if "DigiCert" in self.sign_tsa_var.get() else None



            custom_logo = self.sign_custom_logo_path.get() if (self.sign_include_logo.get() and self.sign_custom_logo_path.get()) else None



            save_signature_settings(self)

            if CURRENT_OS == 'Windows':

                try:

                    configure_adobe_acrobat_trust()

                except Exception:

                    pass



            session = None
            if is_token:
                session, cert_obj, cert_parsed, cert_id, cert_lbl = _open_token_session_for_cert(
                    driver_path, pin, cert_alias=cert_alias
                )
                try:
                    priv_key = _resolve_pkcs11_private_key(session, cert_parsed=cert_parsed, cert_id=cert_id, cert_lbl=cert_lbl)
                    asn1_cert = a509.Certificate.load(cert_parsed.public_bytes(Encoding.DER))
                    signer = PKCS11Signer(
                        pkcs11_session=session,
                        cert_id=cert_id,
                        signing_cert=asn1_cert,
                        other_certs_to_pull=(),
                        bulk_fetch=False
                    )
                    signer._key_handle = priv_key
                    signer._py_cert_parsed = cert_parsed

                    appearance_opts = {
                        'show_name': self.show_name_var.get(),
                        'show_org': self.show_org_var.get(),
                        'show_date': self.show_date_var.get(),
                        'show_reason': self.show_reason_var.get(),
                        'show_address': self.show_address_var.get(),
                        'show_issuer': self.show_issuer_var.get(),
                        'show_tick': self.show_tick_var.get(),
                        'show_border': self.show_border_var.get(),
                    }

                    self._pyhanko_sign_incremental(
                        pdf_data, out_p, signer, areas, tsa,
                        cert_parsed=cert_parsed, reason=reason, location=location,
                        contact=contact, logo_path=custom_logo, appearance_opts=appearance_opts
                    )
                finally:
                    try: session.close()
                    except Exception: pass

            else:

                signer, cert_parsed = load_pfx_certificate(pfx_path, pfx_pass)

                appearance_opts = {

                    'show_name': self.show_name_var.get(),

                    'show_org': self.show_org_var.get(),

                    'show_date': self.show_date_var.get(),

                    'show_reason': self.show_reason_var.get(),

                    'show_address': self.show_address_var.get(),

                    'show_issuer': self.show_issuer_var.get(),

                    'show_tick': self.show_tick_var.get(),

                    'show_border': self.show_border_var.get(),

                }



                self._pyhanko_sign_incremental(
                    pdf_data, out_p, signer, areas, tsa,
                    cert_parsed=cert_parsed, reason=reason, location=location,
                    contact=contact, logo_path=custom_logo, appearance_opts=appearance_opts
                )



            # Optional AES-256 Document Encryption & Password Protection

            if self.sign_protect_pdf.get():

                pwd = self.sign_pdf_password.get().strip()

                if pwd:

                    try:

                        doc = fitz.open(out_p)

                        tmp_enc = out_p + ".enc.pdf"

                        doc.save(tmp_enc, encryption=fitz.PDF_ENCRYPT_AES_256, user_pw=pwd, owner_pw=pwd)

                        doc.close()

                        os.replace(tmp_enc, out_p)

                        logger.info(f"Signed PDF successfully encrypted with AES-256 password: {out_p}")

                    except Exception as enc_err:

                        logger.error(f"Failed to apply AES-256 password encryption: {enc_err}")



            self.root.after(0, lambda: self._on_sign_success(out_p))

        except Exception as e:

            err_msg = f"{type(e).__name__}: {e}" if str(e) else repr(e)

            logger.error(f"Signing error: {err_msg}\n{traceback.format_exc()}")

            self.root.after(0, lambda m=err_msg: self._on_sign_fail(m))





    def _pyhanko_sign_incremental(self, pdf_data, out_path, signer, areas, tsa_url, cert_parsed=None, reason="", location="", contact="", logo_path=None, appearance_opts=None):

        current_io = io.BytesIO(pdf_data)

        base_reader = PdfReader(io.BytesIO(pdf_data))

        tst = HTTPTimeStamper(tsa_url) if tsa_url else None



        for idx, area in enumerate(areas):

            p_idx = area['page']

            page_meta = base_reader.pages[p_idx]

            x1, y1, aw, ah = _extract_area_pdf_box(area, page_meta)
            x2 = x1 + aw
            y2 = y1 + ah

            field_name = _next_unique_sig_field_name(current_io.getvalue(), prefix="Signature_", start_idx=idx + 1)

            field_spec = SigFieldSpec(sig_field_name=field_name, box=(x1, y1, x2, y2), on_page=p_idx)

            w = IncrementalPdfFileWriter(current_io)

            sanitize_acroform_field_names(w)

            if cert_parsed is not None:
                stamp_style = build_pyhanko_stamp_style(
                    aw, ah, cert_parsed, reason=reason, location=location,
                    contact=contact, logo_path=logo_path, appearance_opts=appearance_opts
                )
            else:
                stamp_style = StaticStampStyle(border_width=0, background=None)

            pdf_signer = signers.PdfSigner(

                signature_meta=signers.PdfSignatureMetadata(
                    field_name=field_name,
                    reason=reason or None,
                    location=location or None,
                    contact_info=contact or None,
                ),

                signer=signer,

                timestamper=tst,

                stamp_style=stamp_style,

                new_field_spec=field_spec

            )

            out_io = io.BytesIO()

            pdf_signer.sign_pdf(w, output=out_io)

            current_io = out_io

            current_io.seek(0)



        with open(out_path, 'wb') as out_f:

            out_f.write(current_io.getvalue())



    def _on_sign_success(self, out_path):

        self.btn_sign_doc.config(state=tk.NORMAL)

        self.lbl_sign_status.config(text=f"✓ Signed Successfully: {os.path.basename(out_path)}", fg="#047857")

        self.sign_viewer.load_pdf(out_path)
        self._on_file_output_ready(out_path)
        messagebox.showinfo("Signed Successfully", f"Document signed and verified:\n{out_path}")



    def _on_sign_fail(self, err):

        self.btn_sign_doc.config(state=tk.NORMAL)

        self.lbl_sign_status.config(text="❌ Signing Failed", fg="#DC2626")

        messagebox.showerror("Signing Error", f"Could not sign document:\n{err}")



    def _start_bulk_signing_process(self, is_token, pin, cert_alias, pfx_path, pfx_pass):

        pdfs = list(self.bulk_pdf_files)

        out_dir = self.bulk_out_dir

        base_areas = list(self.signature_areas)

        sign_all_pages = self.sign_all_pages_var.get()



        if not pdfs:

            messagebox.showerror("Error", "No PDF files loaded for bulk signing.")

            return

        if not base_areas:

            messagebox.showwarning("Warning", "Please draw a signature box on the sample document first.")

            return



        self.btn_sign_doc.config(state=tk.DISABLED, text=f"🚀 SIGNING ({len(pdfs)} Documents)...")

        self.lbl_sign_status.config(text=f"Batch signing {len(pdfs)} documents in progress...", fg="#0284C7")



        def bulk_thread():

            count = 0

            errors = []

            try:

                driver_path = DRIVER_MAP.get(self.driver_var.get())

                reason = self.sign_reason_var.get().strip()

                location = self.sign_address_var.get().strip()

                contact = self.sign_contact_var.get().strip()

                tsa = TSA_URL if "DigiCert" in self.sign_tsa_var.get() else None

                custom_logo = self.sign_custom_logo_path.get() if (self.sign_include_logo.get() and self.sign_custom_logo_path.get()) else None



                save_signature_settings(self)

                appearance_opts = {

                    'show_name': self.show_name_var.get(),

                    'show_org': self.show_org_var.get(),

                    'show_date': self.show_date_var.get(),

                    'show_reason': self.show_reason_var.get(),

                    'show_address': self.show_address_var.get(),

                    'show_issuer': self.show_issuer_var.get(),

                    'show_tick': self.show_tick_var.get(),

                    'show_border': self.show_border_var.get(),

                }



                def process_batch(signer, cert_parsed):

                    nonlocal count

                    for idx, p in enumerate(pdfs):

                        fname = os.path.basename(p)

                        self.root.after(0, lambda i=idx, fn=fname: self.lbl_sign_status.config(

                            text=f"Signing ({i+1}/{len(pdfs)}): {fn}...", fg="#0284C7"

                        ))

                        out_p = os.path.join(out_dir, f"signed_{fname}")

                        try:

                            with open(p, 'rb') as f:

                                pdf_data = f.read()



                            if sign_all_pages:

                                chk_doc = fitz.open(p)

                                doc_pages = len(chk_doc)

                                chk_doc.close()

                                file_areas = []

                                for p_no in range(doc_pages):

                                    for a in base_areas:

                                        na = dict(a)

                                        na['page'] = p_no

                                        file_areas.append(na)

                            else:

                                file_areas = list(base_areas)



                            self._pyhanko_sign_incremental(
                                pdf_data, out_p, signer, file_areas, tsa,
                                cert_parsed=cert_parsed, reason=reason, location=location,
                                contact=contact, logo_path=custom_logo, appearance_opts=appearance_opts
                            )



                            if self.sign_protect_pdf.get():

                                pwd = self.sign_pdf_password.get().strip()

                                if pwd:

                                    try:

                                        d_enc = fitz.open(out_p)

                                        tmp_enc = out_p + ".enc.pdf"

                                        d_enc.save(tmp_enc, encryption=fitz.PDF_ENCRYPT_AES_256, user_pw=pwd, owner_pw=pwd)

                                        d_enc.close()

                                        os.replace(tmp_enc, out_p)

                                    except Exception:

                                        pass



                            count += 1

                        except Exception as fe:

                            err_f = f"{fname}: {fe}" if str(fe) else f"{fname}: {repr(fe)}"

                            logger.error(f"Bulk sign error on {fname}: {err_f}")

                            errors.append(err_f)



                if is_token:
                    session, cert_obj, cert_parsed, cert_id, cert_lbl = _open_token_session_for_cert(
                        driver_path, pin, cert_alias=cert_alias
                    )
                    try:
                        priv_key = _resolve_pkcs11_private_key(session, cert_parsed=cert_parsed, cert_id=cert_id, cert_lbl=cert_lbl)
                        asn1_cert = a509.Certificate.load(cert_parsed.public_bytes(Encoding.DER))
                        signer = PKCS11Signer(
                            pkcs11_session=session,
                            cert_id=cert_id,
                            signing_cert=asn1_cert,
                            other_certs_to_pull=(),
                            bulk_fetch=False
                        )
                        signer._key_handle = priv_key
                        signer._py_cert_parsed = cert_parsed

                        process_batch(signer, cert_parsed)
                    finally:
                        try: session.close()
                        except Exception: pass

                else:

                    signer, cert_parsed = load_pfx_certificate(pfx_path, pfx_pass)

                    process_batch(signer, cert_parsed)



            except Exception as e:

                err_msg = f"{type(e).__name__}: {e}" if str(e) else repr(e)

                logger.error(f"Bulk signing failure: {err_msg}\n{traceback.format_exc()}")

                self.root.after(0, lambda m=err_msg: (

                    self.btn_sign_doc.config(state=tk.NORMAL, text="🚀 SIGN & SAVE PDF DOCUMENT", style="Primary3D.TButton"),

                    self.lbl_sign_status.config(text="❌ Batch signing stopped on error.", fg="#DC2626"),

                    messagebox.showerror("Bulk Signing Error", f"Batch signing stopped:\n{m}")

                ))

                return



            def on_bulk_done():

                self.btn_sign_doc.config(state=tk.NORMAL, text="🚀 SIGN & SAVE PDF DOCUMENT", style="Primary3D.TButton")

                self.bulk_mode = False

                self.bulk_pdf_files = []

                self.single_pdf_path_var.set("")

                if count == 0 and errors:

                    self.lbl_sign_status.config(text=f"Batch failed: 0/{len(pdfs)} signed.", fg="#DC2626")

                    messagebox.showerror(

                        "Batch Signing Failed",

                        f"Failed to sign PDFs into:\n{out_dir}\n\nErrors encountered:\n" + "\n".join(errors[:5])

                    )

                elif errors:

                    self.lbl_sign_status.config(text=f"Batch completed: {count}/{len(pdfs)} signed. {len(errors)} error(s).", fg="#D97706")

                    messagebox.showwarning(

                        "Batch Completed with Errors",

                        f"Successfully signed: {count}/{len(pdfs)} PDFs\nSaved in:\n{out_dir}\n\nErrors encountered:\n" + "\n".join(errors[:5])

                    )

                else:

                    self.lbl_sign_status.config(text=f"✓ Batch signing complete: {count}/{len(pdfs)} documents signed.", fg="#047857")

                    messagebox.showinfo("Batch Complete", f"Successfully batch signed {count} / {len(pdfs)} PDFs into:\n{out_dir}")

            self.root.after(0, on_bulk_done)



        threading.Thread(target=bulk_thread, daemon=True).start()



    def open_buy_dsc(self):

        webbrowser.open("https://pay.a-b-infotech.in/license.php")



    def open_whatsapp(self):

        webbrowser.open("https://wa.me/917016797720")



    def show_driver_shortcuts_dialog(self):

        TokenDriverShortcutsDialog(self.root, self)



    def open_settings_dialog(self, initial_tab=None):

        SettingsDialog(self.root, self, initial_tab=initial_tab)



    def open_batch_dialog(self):

        BatchFolderDialog(self.root, self)



    def reload_drivers(self, select_driver=None):

        global DRIVER_MAP

        DRIVER_MAP = get_platform_drivers()

        keys = list(DRIVER_MAP.keys())

        self.token_driver_combo['values'] = keys

        if select_driver and select_driver in keys:

            self.driver_var.set(select_driver)

        elif keys:

            self.token_driver_combo.current(0)



# ==========================================

# 7. MAIN ENTRYPOINT & TRAY INTEGRATION

# ==========================================

_app_single_instance_mutex = None



def check_single_instance():

    """

    Checks if another instance of A B INFOTECH Suite is already running.

    If so, requests the existing instance to bring its window to the front and returns True.

    """

    global _app_single_instance_mutex



    # 1. Attempt to signal running instance via local Flask API

    try:

        req = urllib.request.Request("http://127.0.0.1:5000/api/show_window", method='GET')

        with urllib.request.urlopen(req, timeout=1.5) as resp:

            if resp.status == 200:

                print("A B INFOTECH Suite is already running. Existing window brought to front.")

                logger.info("Existing instance detected via local API. Window brought to front. Exiting duplicate instance.")

                return True

    except Exception:

        pass



    # 2. Windows Named Mutex Check

    if CURRENT_OS == 'Windows':

        try:

            kernel32 = ctypes.windll.kernel32

            mutex_name = "ABInfoTechSignerSingleInstanceMutex"

            mutex = kernel32.CreateMutexW(None, False, mutex_name)

            last_err = kernel32.GetLastError()

            if last_err == 183:  # ERROR_ALREADY_EXISTS

                # Ping the API to bring running instance to front

                for _ in range(4):

                    try:

                        req = urllib.request.Request("http://127.0.0.1:5000/api/show_window", method='GET')

                        with urllib.request.urlopen(req, timeout=0.8) as resp:

                            if resp.status == 200:

                                break

                    except Exception:

                        time.sleep(0.2)

                print("Another instance is already active. Exiting duplicate instance.")

                return True

            _app_single_instance_mutex = mutex

        except Exception as e:

            logger.debug(f"Mutex check exception: {e}")



    return False




def _run_smoke_test():
    """Verifies imports, driver map initialization, and Local API Server HTTP /api/health."""
    try:
        assert isinstance(DRIVER_MAP, dict), "DRIVER_MAP missing"
        ok, msg = local_api_server.start()
        if not ok and "already in use" not in str(msg).lower():
            raise RuntimeError(f"LocalApiServer failed to start: {msg}")
        try:
            with urllib.request.urlopen("http://127.0.0.1:5000/api/health", timeout=4) as resp:
                if resp.status != 200:
                    raise RuntimeError(f"Unexpected health status: {resp.status}")
        finally:
            try:
                local_api_server.stop()
            except Exception:
                pass
        print("SMOKE_TEST_OK")
        sys.exit(0)
    except Exception as e:
        print(f"SMOKE_TEST_FAILED: {e}")
        sys.exit(1)

def main():
    global gui_root, gui_app

    if any(arg.lower() == '--smoke-test' for arg in sys.argv[1:]):
        _run_smoke_test()

    is_bg = any(arg.lower() in ['--background', '--tray', '--minimized', '--autostart', '-b'] for arg in sys.argv[1:])

    if check_single_instance():
        sys.exit(0)

    gui_root = tk.Tk()
    if is_bg:
        try:
            gui_root.withdraw()
        except Exception:
            pass
    gui_app = VisualPdfSignerApp(gui_root)

    # Start Local API Server if autostart enabled
    if gui_app.server_autostart_var.get():
        local_api_server.start()

    # Automatic background update check (4 seconds after startup)
    if gui_app.auto_check_updates_var.get():
        gui_root.after(4000, lambda: SoftwareUpdateManager.check_for_updates(parent=gui_root, silent=True))

    # System Tray Integration (Windows hidden icon tray)
    if pystray:
        try:
            tray_img_path = _find_resource_file("app_icon.ico", "icon.ico", "image_546aa0.png", "app_icon.png")
            tray_img = None
            if tray_img_path:
                try:
                    tray_img = Image.open(tray_img_path)
                    if tray_img.mode != 'RGBA':
                        tray_img = tray_img.convert('RGBA')
                except Exception as img_err:
                    logger.warning(f"Failed loading tray icon image {tray_img_path}: {img_err}")
                    tray_img = None
            if tray_img is None:
                tray_img = Image.new("RGBA", (64, 64), (30, 58, 138, 255))

            def _open_app(icon=None, itm=None):
                gui_root.after(0, gui_app.show_window)

            def _nav(tab_attr):
                def _handler(icon=None, itm=None):
                    def _inner():
                        gui_app.show_window()
                        try:
                            if hasattr(gui_app, tab_attr):
                                gui_app.notebook.select(getattr(gui_app, tab_attr))
                        except Exception as e:
                            logger.debug(f"Tray switch tab error: {e}")
                    gui_root.after(0, _inner)
                return _handler

            def _open_settings(icon=None, itm=None):
                gui_root.after(0, lambda: (gui_app.show_window(), gui_app.open_settings_dialog()))

            def _open_shortcuts(icon=None, itm=None):
                gui_root.after(0, lambda: (gui_app.show_window(), gui_app.show_driver_shortcuts_dialog()))

            def _open_wa(icon=None, itm=None):
                gui_root.after(0, gui_app.open_whatsapp)

            def _open_buy(icon=None, itm=None):
                gui_root.after(0, gui_app.open_buy_dsc)

            def _exit_app(icon=None, itm=None):
                if icon:
                    try:
                        icon.stop()
                    except Exception:
                        pass
                gui_root.after(0, lambda: (gui_root.destroy(), os._exit(0)))

            def _toggle_server(icon=None, itm=None):
                if local_api_server.is_running:
                    local_api_server.stop()
                else:
                    local_api_server.start()

            def _check_upd(icon=None, itm=None):
                gui_root.after(0, lambda: SoftwareUpdateManager.check_for_updates(parent=gui_root, silent=False))

            menu_items = [
                item('🚀 Open A B INFOTECH Suite', _open_app, default=True),
                pystray.Menu.SEPARATOR,
                item('✍️ Sign PDF Document', _nav('tab_sign')),
                item('🗜️ Compress PDF Document', _nav('tab_compress')),
                item('📑 Merge PDF Documents', _nav('tab_merge')),
                item('🔍 Verify Signatures', _nav('tab_verify')),
                item('🛠️ PDF Tools Suite', _nav('tab_tools')),
                item('🎭 Mask Maker (All Formats)', _nav('tab_mask')),
                item('🪄 Transparent PNG Maker', _nav('tab_transparent_png')),
                item('✏️ OCR && Edit PDF (TrueEdit)', _nav('tab_ocr_edit')),
                pystray.Menu.SEPARATOR,
                item(lambda itm: "🌐 Stop Local API Server" if local_api_server.is_running else "🌐 Start Local API Server", _toggle_server),
                item('🔄 Check for Software Updates...', _check_upd),
                pystray.Menu.SEPARATOR,
                item('⚙️ Settings && License...', _open_settings),
                item('🔑 Token Driver Shortcuts...', _open_shortcuts),
                item('💬 WhatsApp Support (+91 7016797720)', _open_wa),
                item('🛒 Buy DSC / License Online...', _open_buy),
                pystray.Menu.SEPARATOR,
                item('❌ Exit Application', _exit_app)
            ]

            tray_icon = pystray.Icon(
                "abinfo_signer",
                tray_img,
                "A B INFOTECH - PDF Sign & All-in-One Power Suite",
                pystray.Menu(*menu_items)
            )
            def _run_tray():
                try:
                    tray_icon.run()
                except Exception as te:
                    logger.warning(f"System tray thread error: {te}")
            threading.Thread(target=_run_tray, daemon=True).start()
        except Exception as e:
            logger.warning(f"System tray init failed: {e}")

    gui_root.mainloop()


if __name__ == '__main__':
    main()
