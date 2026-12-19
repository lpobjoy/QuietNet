"""Checks for passkeys on the relay (cloud/relay.py): signing in with Face ID or Touch ID, a phone or a
security key (WebAuthn), beside the password, which every account keeps.

Run with:  python3 -m unittest discover tests

Standard library only. The relay runs on a spare port on this computer with a throwaway data folder
(the helpers in test_relay.py), and a stand-in device (Device, below) makes and uses passkeys with a
small signer written here for the tests alone. Nothing leaves this machine, and no test runs openssl.

The signature fixtures (P256_KEYS, RSA_KEYS and the rest) were made on 19 December 2026 with the Mac's
own /usr/bin/openssl (LibreSSL 3.3.6), with these commands, for i in 1, 2 and 3:

    openssl ecparam -name prime256v1 -genkey -noout -out ec$i.pem
    openssl ec -in ec$i.pem -pubout -outform DER -out ec$i.pub.der     (x and y: its last 64 bytes)
    openssl ec -in ec$i.pem -pubout -out ec$i.pub.pem
    openssl genrsa -out rsa$i.pem 2048
    openssl rsa -in rsa$i.pem -pubout -out rsa$i.pub.pem
    openssl rsa -in rsa$i.pem -outform DER -out rsa$i.der                (n, e, and for key 1 d, read from it)
    printf 'QuietNet passkey test message one' > m1
    printf 'A second message, signed by the same key.' > m2
    openssl dgst -sha256 -sign ec$i.pem -out ec$i.m1.sig m1              (and m2)
    openssl dgst -sha256 -verify ec$i.pub.pem -signature ec$i.m1.sig m1  (and m2: each said Verified OK)
    openssl dgst -sha256 -sign rsa$i.pem -out rsa$i.m1.sig m1            (and m2)
    openssl dgst -sha256 -verify rsa$i.pub.pem -signature rsa$i.m1.sig m1    (and m2: each said Verified OK)

and once more for the first keys:

    openssl dgst -sha1 -sign rsa1.pem -out rsa1.m1.sha1.sig m1
    openssl dgst -sha512 -sign rsa1.pem -out rsa1.m1.sha512.sig m1
    openssl ec -in ec1.pem -outform DER -out ec1.der                     (d: its bytes 7 to 39)

The test signer (es256_sign, rs256_sign) is checked against openssl: its two ES256 signatures in
SIGNER_MADE were each checked when they were made with

    openssl dgst -sha256 -verify ec1.pub.pem -signature mineN.sig mineN.msg      (Verified OK)

its RS256 signatures were byte for byte openssl's own for all six RSA fixtures (PKCS#1 v1.5 has no
chance in it), and the first P-256 key's private number gives openssl's public key. Tests here check
all three again. The signer is for tests only: the relay never signs anything.
"""
import calendar
import hashlib
import hmac
import html
import http.client
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest import mock
from urllib.parse import urlencode

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_relay import PASSWORD, Browser, RelayCase, relay  # noqa: E402

ORIGIN = "https://relay.example.com"
RP_ID = "relay.example.com"
EMAIL = "lewis@example.com"
SAME_PAGE = {"Sec-Fetch-Site": "same-origin", "Origin": ORIGIN}


# P-256 keys made by openssl: each key's x and y, and (message, DER signature) pairs it made.
P256_KEYS = [
    {"x": "37df1e1785e40dac6b5194a43cf6fdb8382ebcab97260a11f871a12371701b62",
     "y": "f4dbe83b8c2edc1f276c46e324f68e7d5a11acd4137cadb442c55e02ff6d156b",
     "signed": [
         ("51756965744e657420706173736b65792074657374206d657373616765206f6e65",
          ("304602210083485c47b0d471733cba1e0897295b5d30b44044f3cbd91290f7fc18e3122a15022100d1622a8dbfd8e3a6"
           "7647dc740b98b84bcccbc6503661af133c3bf8b04478327f")),
         ("41207365636f6e64206d6573736167652c207369676e6564206279207468652073616d65206b65792e",
          ("304502210095af39e6bd44ef058de98f04b4682e7ce1dd3764218e54fd3b7b97c477e2135c0220573938b55518ba18e4"
           "1f2a52ad4d364e9cfd57e096e3af51388e781354d69e89")),
     ]},
    {"x": "98d784c0745acea3fbdc37edb996ba7d7f1b8972174b02fe06de1a75ddb19adf",
     "y": "509999616852601eb005261b1de3823b9cede51e8d62f7615eb0cb7204e83690",
     "signed": [
         ("51756965744e657420706173736b65792074657374206d657373616765206f6e65",
          ("3044022028ee9b794d2a2b4b26de03bdf3fcdea21e6d3b25564ef6a1944cee9c421d0de402204c9074f7fbde53d51830"
           "aedaaa37ea2479bbaa8b4ccd19b1a99abf9d229ef668")),
         ("41207365636f6e64206d6573736167652c207369676e6564206279207468652073616d65206b65792e",
          ("3046022100f690606d11aaf658e541ef2b9a30d403793ed5c4208f398e25020059ea73231702210089017c46e4045cc3"
           "b7a4ae0af480ea1ab8d90f1d6f3e76b74f895c8a3a853967")),
     ]},
    {"x": "be2a074b8b48f1f8ee561cb831a883bbbc9204cce1af7286b1eb15c11530365d",
     "y": "8f736a3c852d57a63ee50eaf657c4bc1d4588a52a6103d87fd8ae825115b2789",
     "signed": [
         ("51756965744e657420706173736b65792074657374206d657373616765206f6e65",
          ("3044022004a641eaf1f627d417f8969455fb9adf43edd3c551f6db11e67c89d9594d45ba022052de60abd91117df85ba"
           "ce28b2e421e9e9877b2b55a28e1c451f85605c906381")),
         ("41207365636f6e64206d6573736167652c207369676e6564206279207468652073616d65206b65792e",
          ("3045022022d149e4bbc985a77a4b5b8357250324a6d6efed68c8f245e53f50bc0d80f2a2022100876e59ce89345549ab"
           "75c5e2b664caff734fa2a4ca21f881110355f5b2f0c6a6")),
     ]},
]
# The private number of the first P-256 key, read from openssl's own file, for the test signer.
P256_FIRST_D = int("6fd6e47da5a9c4065b6f44678d0bd3ea6966f5904cbf1e0aa85f34cbdc87039b", 16)
# Two signatures the test signer made with that number, each checked by openssl when made: Verified OK.
SIGNER_MADE = [
    ("4d616465206279207468652074657374207369676e65722c206f6e652e",
     ("3044022052db894f22998943bdca7bcfaa819a30fc3570b85c0543abda83d39ace74068902205c6345437c56846a62a7"
      "a53695fac29b7f390ea02a87fe30d23b7eaedecc574a")),
    ("4d616465206279207468652074657374207369676e65722c2074776f2e",
     ("3044022040277d8ff66bdf9ba7a29c9b359a782d63281e3ffc99c5ca9435754a6c273d7502204a441d4c097954e9578d"
      "4d45cb34d7c95efe5af1361a435a657ba859dc7821bb")),
]
# RSA-2048 keys made by openssl: n (hex), e, and (message, signature) pairs it made with SHA-256.
RSA_KEYS = [
    {"n": ("c7706c2134284e91f0d11e81e81286403d09a48a4000280b6ff007dc04d83e1837cf6edaacf058d2e850d9b3b5d1dd66"
           "9666531ffcb11f5cee3fd45835c74100087c35feaaeb8140bbe3e139813b6d123c5c31e57e7ba7eb86244eaf137c6b99"
           "0c34bb91da7d6473aeb0fa588918f314732404b80241577413573aa8f885ac1e978557b0e4ea96c914ae918e2271a404"
           "8da0aed4b42f009997f80bebf538ee6cce0ec016d1ec68493e7920f542cc3b5eecd85269f2e7d45d09967fdf8cf91ac8"
           "87adc976405643f10b71e905b1c9f96f311f99ad392c5f46d7d93efc57cfbb4ac858aa4d1fce97c032cca2483aba13fa"
           "f971d1716203f315d192056f3a1fdd8d"),
    "e": 65537,
     "signed": [
         ("51756965744e657420706173736b65792074657374206d657373616765206f6e65",
          ("aa6ed0f5b92c0ebad34da2b0239ba72f088d99ed9b147d5513dcc190e137519b1df78378eec7808a4d9cb8493ec8c95f"
           "b183f16dac1c75a9057d7ee13cb117d0ef1620f51a8100839ca4d28132a0f504f42c4d1a55d64f8b9bc3820b6b4e87b2"
           "0dfdf7d05f6a1a0f96647ad69138fbbc338c6b310f96de4d4a4c096d8bf5dcc47dc75879a2eaa317e7e63e8bfc94c905"
           "91342da0e3b5be6d0022f6090db5140630b96f393394f3c96a210e7e819a7f8a1cdbb27ad9163f94346edb317c475c9c"
           "9ad92506ab7a66f0838c6ce5a8b41a81844926f179b51fe432c8d25b71b095105832aee1f4c0e720bad2fb3c62b3f87d"
           "9d568e4946dec04523d331ac04a6429f")),
         ("41207365636f6e64206d6573736167652c207369676e6564206279207468652073616d65206b65792e",
          ("0e20a9e80749cb6b154a09f8c414fcd967c227a94111a38926f31b6a8edda62ddec66234e43ed2ba2784912c0a55ead8"
           "723fd37bb081010b7315e8e6855b96eac9797ddac0cb2b4d16593c5224e9f48bc20578f7fcf2076a2ed4ed5effe007c5"
           "ccb1a1ab270dcf252fde618eae30ac5f7dcb60b88323c961d71a300ab493cfefad17670e022dc07995d847b7124f1628"
           "2143ad4ee8691896e43f0a7d4d793dc82679ce5848d6e1c0107685223c190818b06cb26c39e3e49e28f5a8ac5aa384e1"
           "56974f84f80f52cf5cfe02befb12ef8a0fa26ca2c70538e8f4a166a98861d9bf234ff132794850651babf5ce194b74a1"
           "a070b64115a08e1941527a6cba8af74d")),
     ]},
    {"n": ("dca6f6712e4edfe278c071589a55270be6b15dd5607455e3c332347c37595c5fa3ed98b35ce4b43fc6a47fd46cdb5a19"
           "a455f58ed03b6dfc52f85402ed6b5455aadd5cabb9c776a976837c99a995cae4064646952ff885b6281441049436cb7d"
           "8cea55fd6711ba7d0f43db2206b318bd0ddd4a6a302c84848833b182dddb91758c244872b93dcb72ea9c0426069b27c7"
           "9dee75d51770bfe94e9055bef69e3df31d686582294f36b411a521c06800bbd8e8776b6844fe84bce82c77823cf1f1f6"
           "5c7aaea20669307195d814871c29dbe7b923b761f3b0984827e4ac7ae8c44126e2ccc97f028b9dc17d23f4e0796150dd"
           "9ecff60fbbdd4a3eb89b48d3c9fda06f"),
    "e": 65537,
     "signed": [
         ("51756965744e657420706173736b65792074657374206d657373616765206f6e65",
          ("aec830acf5db4c4e96fa7a1367b4e9d3a4999f6561f7b70a3d4099c0849d350bd4aed75a017a3ee080704f16828d31dd"
           "90a7c01f4785bd345799aa412fa533090cd0c3d2ac5505e73a36ce58ce568ef9fbcfcadd07ae155be4ef1bb3e5831a96"
           "f8439842787bc7212449811b5af948f27a537506243e471e939354b4208ffd66be2fb979a80bf4b04925cc24e5856fd0"
           "343bef666a9a7cea010a4b8fe899d91be387d7b9bb2b9d89d4989fdff6d7932396911f2d56136a254f757f41f1dddd92"
           "f2d23e0b97073d3abf5a991b8cbb7882c73ac00c383f018ce9d80f02f1d3cc3ededabcbca511f6df034e8012bd3a3675"
           "843a9787dc89a7fb5b1e779c886062a5")),
         ("41207365636f6e64206d6573736167652c207369676e6564206279207468652073616d65206b65792e",
          ("1891902f7b0014d385b4d540e18dc24ef1bfabc7a5f220f5cd2d500fafefdd4bc0bc45dcb9ebb3ea2ffe475dca148502"
           "e47c488fdac14e30f0835a63b9611f44aae2eb6c3ad99abd0616e15b3316f4f23a2b29b32510cd4cbbcf7fb6dbd26737"
           "4dfe515f4f8537c265621d9fc0db224768b8e8586fe515fba04b06c84894820f66985e9d4960ae5671da2aca59e5c8e0"
           "ac7db5f168296c74d4d8413780c16805b2328c3824b5c57b9398066f09310255dec7c26eb7a500573fc388c9f13b6c66"
           "8a2f10f8803aa009fc69401bd200c9067b5d3af7d5ddb23e4be01e89f8528dad9eb6f39124b03c73b6f7d9453b77386d"
           "8f45e6cf85c224acd5c7613be6dc0ad3")),
     ]},
    {"n": ("9b39ebe7afb5270a90a8ac434ec0bbc9bf868cfea2602a301a3d62a88be24e4ad29a474cf955bd552b5d25e5ca2a7c2d"
           "5f4b515cd975a92d1e23d8dd7e4f42e2f2afdd832808f9858585df59a2cfca06d2241740b76269bb7905472c2a7a3fdd"
           "0ae38bf1e45f1421bf2a5f7f778fa67d4f7a9db0507f2ca5e8e3352eda5986be09eaf0e2ad5c7739b4c36b27d0049f59"
           "223274047b3a810959c974154b222bcfb22810357c0e4796e4be4b6783b7c7dc4d91292efe44feeea120419e33682315"
           "7c008d57eb18efdd9a806daefad2a26492379b3e5dc56f274b3310560e76278dfe7166148ae5ddb27a5cf21e1f301726"
           "8aafe1172c87c50adde73a1b3e05d37b"),
    "e": 65537,
     "signed": [
         ("51756965744e657420706173736b65792074657374206d657373616765206f6e65",
          ("4e701fea4681a98411812c5ae5a9b0055bfa4abcc763754af4a02bb0db8b41e2df03a8e0ba932d92fe5fc12770c4ae78"
           "79f1cbd341f6cd1f4e19466a48a5a87b05ba6f089e335ff39e000e9ea699f808e6dab9056f648fc3be280fe74dc54bc8"
           "e2f12aa639047b705f47596d6dbdaec0260ab34cb5fb8f03185445cb3d9c549feac86d5cc930a57b6ab7ac6b70b06085"
           "9b519db9ac55d3f4162365c50a6280595c90557eaf91bc65e630f3210bf486fb126a3af8c224a353ea0ffa90fdf55ab9"
           "840e606e7afcda2deadb93a33e08c67bb2a96b1b3f1153a4d3a50d99e447f8f8e288f9cb5329afa55a05d863aaad06d8"
           "c8a33392a668ef11afa1c383b3a9e4e6")),
         ("41207365636f6e64206d6573736167652c207369676e6564206279207468652073616d65206b65792e",
          ("97cce55a058ad527fcf4ab6853a2215c5e4e254d38e744dd6b31644ac6b62d69c4464ed1d6f960465bf0a2702a6af97d"
           "fa5bac6e9b47316fe46076c7b54537c868e234ea26ce2c44978a122ec1c7d05f30b0e7cca67457b16b014aafe31fe299"
           "17c5da90ef91160a89f6d50950792da5b00200108a71137f625ec5f15074958140dfa55a9031481411763e13c96ca85f"
           "4a5e69868af196b505270e82f6d32d2f951c96e875c4fe26c190c1fee29a3d14d9214c0b40e1be14b29eadf3e8cda93a"
           "dc8849b7822e1ade3a8bfbc5bc4f8509c8d3aa9298be4afd86daefdc89a3a894c4e539404fb2316f3c7a86ca8d10ebfa"
           "7c31102086ef9f045e715e24e769f415")),
     ]},
]
# The first RSA key's private exponent, for the test signer, and that key's signatures over the first
# message padded for SHA-1 and for SHA-512 instead of SHA-256.
RSA_FIRST_D = int(("b8cf8ac3b20b6fd3792eaf707dd73ca4a66b1b18297a7ba12d9766111244383644f169ae25f78ab7d623a5b90c516f32"
    "b3481adb5753e2d640c8d142f482b1cf100dda1325db9a289c73ecaf56fbf474a38e63866090c1e854a3ac6e3c465d86"
    "b372e225a42bf23be8b383292bd1fcdf045b6a2c019aff29470adc06dc55324a7ab3f23c682882b9d07e0f6bdbe591e2"
    "b4198c1e7e3a3603eba7c120465e1bd4dfadc73c8cdd51ac822f14d9f01704270d066e86970c1a7224571c958c59cdeb"
    "53eae6cdeb18ead36224465673e6daa071013030ec7ab0eb690afa2555903117091f80353537fbf5b73c4e4ec78562b7"
    "c0f076bee927045e5d2096ead7b5f941"), 16)
RSA_FIRST_SHA1 = ("164b8f551591c0677603cdb55314293c9754c451e64c7c0af2c94545c26f0656b7d026b928e7a486d7d64a3b9ff7ac3f"
    "695c91430e32da3bfe48103457ead837507be2dd6a5ca792a45890e095b7ed267da255cc27ed14b0fddd5cbd3589c39f"
    "5a4ecb32516a173f232b5c879a8d2c5a301f0bb6d43ee94cc73d394def9c9d27f0c4d285b318763caea2bf604834be92"
    "8ac4a991cdcaa680d91ce35bada127c0647b38f5e4cc494a0f68052258324847e19b71c3c418974611aab8de124f2a5e"
    "15ddf12bb7cc3360ed5c4febbb789e1fe45cb34433139570f7076b5e98721911d0d693650625ffdf9842db69a3cf0edb"
    "065e53e7a533454d9d330119720edb32")
RSA_FIRST_SHA512 = ("5faf9ee09e182480426b663865d29b19e38bdbe1e0414d7d57f7d5c4680dd916f85f1a54f5818b628530c90008874465"
    "09c79fd4949d66c28f0937f10e34b18c0d00125e4c669e08eca7863e361cacac81dc0dc8cbae5c4a4bd3bed405d99369"
    "8067f7c34de7d23c4e1c92005e93f923a39c6a63eed9995461e184a84e99634814fd0df6699d3993bffd7cdecad0991b"
    "809cf41c577770fc4eae140d3ab04764d632c178d90832e02660f63b4fd12a320bfbf5c6536721dbbd09752009b4beee"
    "06bfaaf7699e21cdd693bb8b3aca5b85d2cd887610277799807be172b36b3b0a5cdf791b0bc02dc5a65b275de5404002"
    "d1d8a5d670ecf169221377a00d280528")


# ------------------------------------------------------------------ the test signer (tests only)

# The P-256 curve, written out again here so that the test signer does not lean on the relay's own
# arithmetic: the two are checked against each other, and both against openssl.
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
A = P - 3
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
RSA_SHA256_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def point_sum(a, b):
    """Two points of P-256 added (None is infinity), for the test signer only."""
    if a is None or b is None:
        return a or b
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        m = (3 * a[0] * a[0] + A) * pow(2 * a[1], P - 2, P) % P
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], P - 2, P) % P
    x = (m * m - a[0] - b[0]) % P
    return x, (m * (a[0] - x) - a[1]) % P


def times(k, point):
    """k times a point of P-256, by doubling and adding from the lowest bit."""
    total, add = None, point
    while k:
        if k & 1:
            total = point_sum(total, add)
        add = point_sum(add, add)
        k >>= 1
    return total


def der_integer(n):
    """A positive whole number as a DER INTEGER."""
    body = n.to_bytes((n.bit_length() + 8) // 8, "big")
    return b"\x02" + bytes([len(body)]) + body


def der_pair(r, s):
    """(r, s) as an ECDSA signature in DER."""
    inner = der_integer(r) + der_integer(s)
    return b"\x30" + bytes([len(inner)]) + inner


def es256_sign(d, message):
    """An ECDSA P-256 SHA-256 signature by the private number d, in DER. The secret number k is made
    from d and the message, so the same message always gives the same signature (a test must not
    depend on chance). For tests only."""
    digest = hashlib.sha256(message).digest()
    e = int.from_bytes(digest, "big")
    for counter in range(100):
        k = int.from_bytes(hmac.new(d.to_bytes(32, "big"), counter.to_bytes(4, "big") + digest,
                                    hashlib.sha256).digest(), "big") % N
        if not k:
            continue
        r = times(k, G)[0] % N
        s = pow(k, N - 2, N) * (e + r * d) % N
        if r and s:
            return der_pair(r, s)
    raise AssertionError("no signature found")


def rs256_sign(n, d, message, encoded=None):
    """An RSA PKCS#1 v1.5 SHA-256 signature by the private exponent d. For tests only. `encoded` signs
    that padded message instead of the proper one, to make signatures with bad padding."""
    k = (n.bit_length() + 7) // 8
    t = RSA_SHA256_INFO + hashlib.sha256(message).digest()
    em = encoded if encoded is not None else b"\x00\x01" + b"\xff" * (k - 3 - len(t)) + b"\x00" + t
    return pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")


def der_numbers(der):
    """(r, s) from a DER signature the tests made or were given (read loosely: tests only)."""
    r_len = der[3]
    r = int.from_bytes(der[4:4 + r_len], "big")
    s = int.from_bytes(der[6 + r_len:6 + r_len + der[5 + r_len]], "big")
    return r, s


def flip(data, index=-1, bit=1):
    """`data` with one bit changed in the byte at `index`."""
    data = bytearray(data)
    data[index] ^= bit
    return bytes(data)


def cbor(value):
    """`value` as CBOR, as much as the tests need: whole numbers, bytes, text, lists, dicts (in the
    order given), True, False and None."""
    def head(major, n):
        """The first bytes of a CBOR item: its kind and number."""
        if n < 24:
            return bytes([major << 5 | n])
        for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
            if n < 1 << (8 * size):
                return bytes([major << 5 | info]) + n.to_bytes(size, "big")
        raise ValueError(n)
    if value is True or value is False or value is None:
        return bytes([{False: 0xf4, True: 0xf5, None: 0xf6}[value]])
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        data = value.encode("utf-8")
        return head(3, len(data)) + data
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(cbor(v) for v in value)
    if isinstance(value, dict):
        return head(5, len(value)) + b"".join(cbor(k) + cbor(v) for k, v in value.items())
    raise TypeError(value)


def b64(data):
    """Bytes as base64url with no padding, as a browser's script sends them."""
    return relay.b64url(data)


def p256_cose(point):
    """A P-256 public key as a COSE key."""
    return cbor({1: 2, 3: -7, -1: 1, -2: point[0].to_bytes(32, "big"), -3: point[1].to_bytes(32, "big")})


def rsa_cose(n, e):
    """An RSA public key as a COSE key."""
    return cbor({1: 3, 3: -257, -1: n.to_bytes((n.bit_length() + 7) // 8, "big"), -2: e.to_bytes(3, "big")})


UP_UV = 0x01 | 0x04
FIRST_RSA = (int(RSA_KEYS[0]["n"], 16), RSA_KEYS[0]["e"])


class Device:
    """A stand-in for a phone's, computer's or security key's passkeys, made of the test signer: it
    makes passkeys and signs sign-ins as a real one would, and every field can be changed by a test
    (keyword arguments to create() and get()). Its passkeys are kept by id."""

    def __init__(self, kind="ES256", seed=b"one"):
        """A device whose passkeys are of `kind` ('ES256' or 'RS256'); `seed` makes its keys differ
        from another device's."""
        self.kind, self.seed, self.made = kind, seed, 0
        self.passkeys = {}      # passkey id -> {"key": private part, "cose": bytes, "handle": bytes, "count": int}

    def new_key(self):
        """A new key pair: (the private part, the public key as COSE)."""
        self.made += 1
        if self.kind == "RS256":
            return RSA_FIRST_D, rsa_cose(*FIRST_RSA)
        d = int.from_bytes(hashlib.sha256(self.seed + b"%d" % self.made).digest(), "big") % N or 1
        return d, p256_cose(times(d, G))

    def sign(self, key, message):
        """Sign `message` with the private part `key`."""
        if self.kind == "RS256":
            return rs256_sign(FIRST_RSA[0], key, message)
        return es256_sign(key, message)

    def create(self, options, origin=ORIGIN, kind="webauthn.create", challenge=None, cross_origin=False,
               rp_id=RP_ID, flags=UP_UV | 0x40, cose=None, fmt="none", statement=None, cred_id=None,
               named_id=None, attested=True, extra=b"", name=None, more=None):
        """Make a passkey for the relay's `options` (from POST /passkeys/begin) and return the credential
        as /passkey.js would post it. Each keyword changes one thing a real device would do; `more` adds
        entries to the attestation object."""
        key, real_cose = self.new_key()
        cred_id = cred_id or hashlib.sha256(self.seed + b"id%d" % self.made).digest()[:16]
        client = json.dumps({"type": kind, "challenge": challenge or options["challenge"], "origin": origin,
                             "crossOrigin": cross_origin}).encode()
        data = hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + (0).to_bytes(4, "big")
        if attested:
            data += bytes(16) + len(cred_id).to_bytes(2, "big") + cred_id + (cose or real_cose)
        data += extra
        parts = {"fmt": fmt, "attStmt": statement if statement is not None else {}, "authData": data}
        parts.update(more or {})
        attestation = cbor(parts)
        self.passkeys[cred_id] = {"key": key, "handle": relay.from_b64url(options["user"]["id"], 64), "count": 0}
        named = named_id or cred_id
        body = {"id": b64(named), "rawId": b64(named), "type": "public-key",
                "response": {"clientDataJSON": b64(client), "attestationObject": b64(attestation)}}
        if name is not None:
            body["name"] = name
        return body

    def get(self, options, cred_id=None, origin=ORIGIN, kind="webauthn.get", challenge=None, cross_origin=False,
            rp_id=RP_ID, flags=UP_UV, count=None, handle=None, signed_extra=b"", signature=None, extra=b""):
        """Sign in with one of this device's passkeys (the last made, unless `cred_id` says) for the
        relay's `options` (from POST /login/passkey/begin), returning what /passkey.js would post.
        Each keyword changes one thing a real device would do; `count` is the sign count sent (by
        default 0, as passkeys shared between a person's devices send); `extra` is put at the end of
        the authenticator data, and signed with it."""
        cred_id = cred_id or list(self.passkeys)[-1]
        held = self.passkeys[cred_id]
        client = json.dumps({"type": kind, "challenge": challenge or options["challenge"], "origin": origin,
                             "crossOrigin": cross_origin}).encode()
        data = hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + (count or 0).to_bytes(4, "big") + extra
        sig = signature if signature is not None else self.sign(
            held["key"], data + hashlib.sha256(client).digest() + signed_extra)
        return {"id": b64(cred_id), "rawId": b64(cred_id), "type": "public-key",
                "response": {"clientDataJSON": b64(client), "authenticatorData": b64(data), "signature": b64(sig),
                             "userHandle": b64(handle if handle is not None else held["handle"])}}


class Jar:
    """A small browser that keeps every cookie it is given, with the flags each came with (the one in
    test_relay.py keeps only the first), and sends a passkey post the way /passkey.js does. It asks for
    pages at the relay's own address (the Host header `host`, RP_ID unless a test says otherwise), as a
    browser that opened https://relay.example.com would, though it reaches the relay on this computer."""

    def __init__(self, port, host=RP_ID):
        """A browser with no cookies, asking for pages at `host`."""
        self.port, self.host, self.cookies, self.flags = port, host, {}, {}

    def request(self, method, path, form=None, data=None, raw=None, headers=None):
        """Send one request; return (status, text, answer). `form` is sent as a form, `data` as JSON,
        `raw` as it is (with whatever Content-Type `headers` gives)."""
        headers = dict(headers or {})
        headers.setdefault("Host", self.host)
        body = raw
        if form is not None:
            body = urlencode(form)
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        if data is not None:
            body = json.dumps(data)
            headers.setdefault("Content-Type", "application/json")
        if self.cookies:
            headers["Cookie"] = "; ".join("%s=%s" % kv for kv in self.cookies.items())
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, body=body, headers=headers)
            r = conn.getresponse()
            text = r.read().decode("utf-8", "replace")
        finally:
            conn.close()
        for line in r.msg.get_all("Set-Cookie") or []:
            name, _, rest = line.partition("=")
            value = rest.split(";")[0]
            self.flags[name] = line
            if value and "Max-Age=0" not in line:
                self.cookies[name] = value
            else:
                self.cookies.pop(name, None)
        return r.status, text, r

    def get(self, path, **kw):
        """GET `path`."""
        return self.request("GET", path, **kw)

    def post(self, path, **kw):
        """POST to `path`."""
        return self.request("POST", path, **kw)

    def passkey_post(self, path, data=None, headers=None):
        """POST `data` as JSON to `path` as /passkey.js does, from the relay's own page; returns
        (status, the answer's JSON, answer)."""
        status, text, r = self.post(path, data=data if data is not None else {}, headers=dict(SAME_PAGE, **(headers or {})))
        try:
            answer = json.loads(text)
        except ValueError:
            answer = {"page": text}
        return status, answer, r


class PasskeyCase(RelayCase):
    """A relay whose public address is https://relay.example.com, with one account (lewis@example.com)
    signed in in a Jar, which has just proved who it is, and a stand-in device."""

    def setUp(self):
        """Point passkeys at the test address and sign in."""
        super().setUp()
        patcher = mock.patch.dict(os.environ, {"QUIETNET_RELAY_URL": ORIGIN})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.uid = self.make_account(EMAIL)
        self.jar = self.jar_for(EMAIL)
        self.device = Device()

    def jar_for(self, email):
        """A Jar signed in to `email` with the password."""
        jar = Jar(self.port)
        status, _, r = jar.post("/login", form={"email": email, "password": PASSWORD})
        self.assertEqual((status, r.getheader("Location")), (303, "/"))
        return jar

    def begin_adding(self, jar=None):
        """Press Add a passkey: the relay's options (asserting it gave them)."""
        status, options, _ = (jar or self.jar).passkey_post("/passkeys/begin")
        self.assertEqual(status, 200, options)
        return options

    def add(self, jar=None, device=None, **change):
        """Add a passkey from `device` to the account signed in in `jar`, with any `change` to what the
        device sends. Returns (status, answer)."""
        jar, device = jar or self.jar, device or self.device
        credential = device.create(self.begin_adding(jar), **change)
        status, answer, _ = jar.passkey_post("/passkeys/finish", credential)
        return status, answer

    def added(self, jar=None, device=None, **change):
        """Add a passkey and check it was added; returns its id as the device knows it."""
        status, answer = self.add(jar, device, **change)
        self.assertEqual((status, answer), (200, {"ok": True, "go": "/passkeys?done=added"}))
        return list((device or self.device).passkeys)[-1]

    def begin_signing_in(self, jar):
        """Press Sign in with a passkey: the relay's options (asserting it gave them)."""
        status, options, _ = jar.passkey_post("/login/passkey/begin")
        self.assertEqual(status, 200, options)
        return options

    def sign_in(self, device=None, jar=None, **change):
        """Sign in with the device's last passkey in a new Jar (or `jar`), with any `change` to what
        the device sends. Returns (status, answer, the jar)."""
        jar = jar or Jar(self.port)
        answer = (device or self.device).get(self.begin_signing_in(jar), **change)
        status, reply, _ = jar.passkey_post("/login/passkey/finish", answer)
        return status, reply, jar

    def refused_sign_in(self, **change):
        """Sign in with a change that must be refused; check it was, with the one sentence, and that the
        browser is not signed in."""
        status, reply, jar = self.sign_in(**change)
        self.assertEqual((status, reply), (400, {"error": relay.PASSKEY_SIGN_IN_FAILED}))
        self.assertNotIn("qn_session", jar.cookies)
        return jar

    def refused_adding(self, sentence=None, code=400, **change):
        """Add a passkey with a change that must be refused; check it was and that nothing was stored."""
        status, answer = self.add(**change)
        self.assertEqual((status, answer), (code, {"error": sentence or relay.PASSKEY_NOT_ADDED}))
        self.assertEqual(self.stored(), [])

    def stored(self, uid=None):
        """The passkeys stored for an account (this test's own by default): (id, name, sign count) each."""
        return relay.sql("SELECT id, name, sign_count FROM passkeys WHERE user_id=? ORDER BY id", (uid or self.uid,))

    def another_session(self, email=EMAIL):
        """A Jar signed in to `email` with a session of its own, which has just proved who it is. (Two
        sign-ins to one account in the same second are given the same session cookie, so the second
        browser's is made here, a few seconds longer-lived, rather than by signing in again.)"""
        uid, pw = relay.sql("SELECT id, pw FROM users WHERE email=?", (email,), one=True)
        gen = relay.sql("SELECT COALESCE(session_gen, 0) FROM users WHERE id=?", (uid,), one=True)[0]
        msg = "%d.%d.%d" % (uid, gen, int(time.time() + relay.SESSION_HOURS * 3600) + 7)
        jar = Jar(self.port)
        jar.cookies["qn_session"] = msg + "." + relay.session_signature(msg, pw)
        jar.cookies["qn_recent"] = relay.recent_mark(jar.cookies["qn_session"], time.time())
        self.assertNotEqual(jar.cookies["qn_session"], self.jar.cookies["qn_session"])
        return jar

    def not_recent(self, jar=None):
        """Make the jar's sign-in older than ten minutes, as far as the relay can tell."""
        (jar or self.jar).cookies.pop("qn_recent", None)

    def number(self, jar=None):
        """The relay's number for the account's first passkey."""
        return self.stored()[0][0]



# ------------------------------------------------------------------ the signature checks, against openssl

def p256_point(key):
    """A fixture's P-256 public key as (x, y)."""
    return int(key["x"], 16), int(key["y"], 16)


def rsa_key(key):
    """A fixture's RSA public key as (n, e)."""
    return int(key["n"], 16), key["e"]


def p256_cases():
    """Every (key, message, signature) openssl made for P-256."""
    return [(p256_point(k), bytes.fromhex(m), bytes.fromhex(s)) for k in P256_KEYS for m, s in k["signed"]]


def rsa_cases():
    """Every (key, message, signature) openssl made for RSA."""
    return [(rsa_key(k), bytes.fromhex(m), bytes.fromhex(s)) for k in RSA_KEYS for m, s in k["signed"]]


class P256Signatures(unittest.TestCase):
    """ecdsa_p256_verify() against signatures openssl made, and each kind of damage to them."""

    def test_every_p256_signature_openssl_made_is_accepted(self):
        for point, message, sig in p256_cases():
            self.assertTrue(relay.ecdsa_p256_verify(point, message, sig))

    def test_a_p256_signature_over_a_changed_message_is_refused(self):
        for point, message, sig in p256_cases():
            self.assertFalse(relay.ecdsa_p256_verify(point, flip(message, 0), sig))

    def test_a_p256_signature_with_a_bit_changed_is_refused(self):
        for point, message, sig in p256_cases():
            self.assertFalse(relay.ecdsa_p256_verify(point, message, flip(sig, -1)))

    def test_a_p256_signature_with_r_changed_is_refused(self):
        for point, message, sig in p256_cases():
            r, s = der_numbers(sig)
            self.assertFalse(relay.ecdsa_p256_verify(point, message, der_pair(r ^ 1, s)))

    def test_a_p256_signature_with_s_changed_is_refused(self):
        for point, message, sig in p256_cases():
            r, s = der_numbers(sig)
            self.assertFalse(relay.ecdsa_p256_verify(point, message, der_pair(r, s ^ 1)))

    def test_a_p256_signature_checked_with_another_key_is_refused(self):
        point, message, sig = p256_cases()[0]
        self.assertFalse(relay.ecdsa_p256_verify(p256_point(P256_KEYS[1]), message, sig))

    def test_a_p256_key_with_a_bit_changed_is_refused(self):
        for (x, y), message, sig in p256_cases():
            self.assertFalse(relay.ecdsa_p256_verify((x ^ 1, y), message, sig))

    def test_an_r_or_s_of_zero_is_refused(self):
        point, message, sig = p256_cases()[0]
        r, s = der_numbers(sig)
        self.assertFalse(relay.ecdsa_p256_verify(point, message, der_pair(0, s)))
        self.assertFalse(relay.ecdsa_p256_verify(point, message, der_pair(r, 0)))

    def test_an_r_or_s_of_n_or_more_is_refused(self):
        point, message, sig = p256_cases()[0]
        r, s = der_numbers(sig)
        for bad in (der_pair(N, s), der_pair(r, N), der_pair(r + N, s), der_pair(r, s + N)):
            self.assertFalse(relay.ecdsa_p256_verify(point, message, bad))

    def test_the_other_s_for_the_same_signature_is_accepted(self):
        # WebAuthn does not ask for "low S": N - s is the same signature written the other way.
        for point, message, sig in p256_cases():
            r, s = der_numbers(sig)
            self.assertTrue(relay.ecdsa_p256_verify(point, message, der_pair(r, N - s)))

    def test_a_point_off_the_curve_is_refused(self):
        point, message, sig = p256_cases()[0]
        self.assertFalse(relay.p256_on_curve((point[0], point[1] + 1)))
        self.assertFalse(relay.ecdsa_p256_verify((point[0], point[1] + 1), message, sig))

    def test_a_key_written_with_a_number_past_the_field_is_refused_for_a_signature_good_for_the_real_key(self):
        # (x, y + P) is the same point once worked modulo P, so only the check on the key refuses it.
        (x, y), message, sig = p256_cases()[0]
        self.assertFalse(relay.ecdsa_p256_verify((x, y + P), message, sig))

    def test_a_point_with_a_number_past_the_field_is_refused(self):
        x, y = p256_point(P256_KEYS[0])
        self.assertFalse(relay.p256_on_curve((x + P, y)))

    def test_a_der_signature_with_spare_bytes_after_it_is_refused(self):
        point, message, sig = p256_cases()[0]
        self.assertFalse(relay.ecdsa_p256_verify(point, message, sig + b"\x00"))
        with self.assertRaises(relay.PasskeyProblem):
            relay.der_signature(sig + b"\x00")

    def test_a_der_signature_with_spare_bytes_inside_its_sequence_is_refused(self):
        point, message, sig = [case for case in p256_cases() if len(case[2]) < 72][0]     # room for one more byte
        inner = sig[2:] + b"\x00"
        self.assertFalse(relay.ecdsa_p256_verify(point, message, b"\x30" + bytes([len(inner)]) + inner))

    def test_a_der_signature_whose_length_is_wrong_is_refused(self):
        point, message, sig = p256_cases()[0]
        for bad in (sig[:1] + bytes([sig[1] + 1]) + sig[2:] + b"\x00",    # says one byte more, and has it
                    sig[:1] + bytes([sig[1] - 1]) + sig[2:],               # says one byte less
                    sig[:-1]):                                             # cut short
            self.assertFalse(relay.ecdsa_p256_verify(point, message, bad))

    def test_a_der_integer_whose_own_length_is_wrong_is_refused(self):
        point, message, sig = p256_cases()[0]
        bad = sig[:3] + bytes([sig[3] - 1]) + sig[4:]
        self.assertFalse(relay.ecdsa_p256_verify(point, message, bad))

    def test_a_der_integer_with_a_needless_zero_in_front_is_refused(self):
        r, s = 0x1234, 0x5678
        padded = b"\x02\x03\x00\x12\x34" + der_integer(s)
        with self.assertRaises(relay.PasskeyProblem):
            relay.der_signature(b"\x30" + bytes([len(padded)]) + padded)
        self.assertEqual(relay.der_signature(der_pair(r, s)), (r, s))

    def test_a_negative_der_integer_is_refused(self):
        inner = b"\x02\x01\x85" + der_integer(5)
        with self.assertRaises(relay.PasskeyProblem):
            relay.der_signature(b"\x30" + bytes([len(inner)]) + inner)

    def test_a_der_signature_in_the_long_length_form_is_refused(self):
        point, message, sig = p256_cases()[0]
        self.assertFalse(relay.ecdsa_p256_verify(point, message, b"\x30\x81" + sig[1:]))


class RsaSignatures(unittest.TestCase):
    """rsa_sha256_verify() against signatures openssl made, and each kind of damage to them."""

    def test_every_rsa_signature_openssl_made_is_accepted(self):
        for key, message, sig in rsa_cases():
            self.assertTrue(relay.rsa_sha256_verify(key, message, sig))

    def test_an_rsa_signature_over_a_changed_message_is_refused(self):
        for key, message, sig in rsa_cases():
            self.assertFalse(relay.rsa_sha256_verify(key, flip(message, 0), sig))

    def test_an_rsa_signature_with_a_bit_changed_is_refused(self):
        for key, message, sig in rsa_cases():
            self.assertFalse(relay.rsa_sha256_verify(key, message, flip(sig, 100)))

    def test_an_rsa_signature_checked_with_another_key_is_refused(self):
        key, message, sig = rsa_cases()[0]
        self.assertFalse(relay.rsa_sha256_verify(rsa_key(RSA_KEYS[1]), message, sig))

    def test_an_rsa_key_with_a_bit_changed_is_refused(self):
        for (n, e), message, sig in rsa_cases():
            self.assertFalse(relay.rsa_sha256_verify((n ^ 2, e), message, sig))

    def test_an_rsa_signature_padded_for_sha1_is_refused(self):
        key, message, _ = rsa_cases()[0]
        self.assertFalse(relay.rsa_sha256_verify(key, message, bytes.fromhex(RSA_FIRST_SHA1)))

    def test_an_rsa_signature_padded_for_sha512_is_refused(self):
        key, message, _ = rsa_cases()[0]
        self.assertFalse(relay.rsa_sha256_verify(key, message, bytes.fromhex(RSA_FIRST_SHA512)))

    def test_an_rsa_signature_of_the_wrong_length_is_refused(self):
        key, message, sig = rsa_cases()[0]
        self.assertFalse(relay.rsa_sha256_verify(key, message, b"\x00" + sig))
        self.assertFalse(relay.rsa_sha256_verify(key, message, sig[1:]))

    def test_an_rsa_signature_not_below_the_modulus_is_refused(self):
        # A good signature plus n is the same number modulo n, so only the check against n refuses it.
        n, e = FIRST_RSA
        for i in range(200):        # the first message whose signature plus n still fits in 256 bytes
            message = b"message %d" % i
            good = int.from_bytes(rs256_sign(n, RSA_FIRST_D, message), "big")
            if good + n < 256 ** 256:
                break
        self.assertTrue(relay.rsa_sha256_verify((n, e), message, good.to_bytes(256, "big")))
        self.assertFalse(relay.rsa_sha256_verify((n, e), message, (good + n).to_bytes(256, "big")))

    def test_rsa_padding_cut_short_with_spare_bytes_after_the_digest_is_refused(self):
        # A signature whose padding is short and whose digest is followed by other bytes: a loose
        # reader that finds the digest by walking the padding would take it.
        n, e = FIRST_RSA
        message = b"QuietNet passkey test message one"
        t = RSA_SHA256_INFO + hashlib.sha256(message).digest()
        loose = b"\x00\x01" + b"\xff" * 8 + b"\x00" + t
        loose += b"\x00" * (256 - len(loose))
        self.assertFalse(relay.rsa_sha256_verify((n, e), message, rs256_sign(n, RSA_FIRST_D, message, loose)))

    def test_rsa_padding_with_a_byte_other_than_ff_is_refused(self):
        n, e = FIRST_RSA
        message = b"QuietNet passkey test message one"
        t = RSA_SHA256_INFO + hashlib.sha256(message).digest()
        odd = b"\x00\x01" + b"\xff" * 100 + b"\xfe" + b"\xff" * (256 - 3 - len(t) - 101) + b"\x00" + t
        self.assertFalse(relay.rsa_sha256_verify((n, e), message, rs256_sign(n, RSA_FIRST_D, message, odd)))


class TheTestSigner(unittest.TestCase):
    """The signer the flows below use is checked against openssl, so that a flow that passes says the
    relay accepts what a real device makes."""

    def test_the_test_signers_first_p256_key_is_openssls(self):
        self.assertEqual(times(P256_FIRST_D, G), p256_point(P256_KEYS[0]))

    def test_the_test_signer_makes_the_p256_signatures_openssl_verified(self):
        for message, sig in SIGNER_MADE:
            self.assertEqual(es256_sign(P256_FIRST_D, bytes.fromhex(message)).hex(), sig)

    def test_the_relay_accepts_the_p256_signatures_openssl_verified_from_the_test_signer(self):
        for message, sig in SIGNER_MADE:
            self.assertTrue(relay.ecdsa_p256_verify(p256_point(P256_KEYS[0]), bytes.fromhex(message), bytes.fromhex(sig)))

    def test_the_test_signers_rsa_signatures_are_openssls_own(self):
        n, _ = FIRST_RSA
        for message, sig in RSA_KEYS[0]["signed"]:
            self.assertEqual(rs256_sign(n, RSA_FIRST_D, bytes.fromhex(message)).hex(), sig)


# ------------------------------------------------------------------ CBOR and COSE

class CborReading(unittest.TestCase):
    """cbor_decode(): the shapes WebAuthn uses, and every malformed form refused."""

    def refused(self, data):
        """Check `data` is refused."""
        with self.assertRaises(relay.PasskeyProblem):
            relay.cbor_decode(data)

    def test_whole_numbers_in_every_size_are_read(self):
        for n in (0, 23, 24, 255, 256, 65535, 65536, 2 ** 32 - 1, 2 ** 32, 2 ** 64 - 1):
            self.assertEqual(relay.cbor_decode(cbor(n)), n)

    def test_negative_numbers_are_read(self):
        for n in (-1, -7, -24, -25, -257, -2 ** 64):
            self.assertEqual(relay.cbor_decode(cbor(n)), n)

    def test_bytes_and_text_are_read(self):
        self.assertEqual(relay.cbor_decode(cbor([b"\x00\xff", "none", "", b""])), [b"\x00\xff", "none", "", b""])

    def test_true_false_and_null_are_read(self):
        self.assertEqual(relay.cbor_decode(cbor([True, False, None])), [True, False, None])

    def test_an_attestation_object_is_read(self):
        value = {"fmt": "none", "attStmt": {}, "authData": b"\x01" * 37}
        self.assertEqual(relay.cbor_decode(cbor(value)), value)

    def test_a_cose_key_with_number_labels_is_read(self):
        value = {1: 2, 3: -7, -1: 1, -2: b"x" * 32, -3: b"y" * 32}
        self.assertEqual(relay.cbor_decode(cbor(value)), value)

    def test_a_value_can_be_read_from_the_middle_of_more(self):
        data = b"\xaa" + cbor({1: 2}) + b"\xbb"
        self.assertEqual(relay.cbor_decode_start(data, 1), ({1: 2}, len(data) - 1))

    def test_spare_bytes_after_the_value_are_refused(self):
        self.refused(cbor({1: 2}) + b"\x00")

    def test_lengths_left_open_are_refused(self):
        for data in (b"\x5f\x41\x00\xff", b"\x7f\x61a\xff", b"\x9f\x01\xff", b"\xbf\x01\x02\xff"):
            self.refused(data)

    def test_a_map_naming_one_key_twice_is_refused(self):
        self.refused(b"\xa2\x01\x02\x01\x03")
        self.refused(b"\xa2\x61a\x01\x61a\x02")

    def test_nesting_too_deep_is_refused(self):
        self.refused(b"\x81" * (relay.CBOR_MOST_DEPTH + 1) + b"\x00")
        self.assertEqual(relay.cbor_decode(b"\x81" * relay.CBOR_MOST_DEPTH + b"\x00"), eval_nested(relay.CBOR_MOST_DEPTH))

    def test_a_length_past_the_end_is_refused(self):
        for data in (b"\x45abc", b"\x65abc", b"\x83\x01\x02", b"\xa2\x01\x02", b"\x19\x01", b"\x5a\xff\xff\xff\xff"):
            self.refused(data)

    def test_a_length_past_the_end_is_refused_when_reading_from_the_middle(self):
        for data in (b"\x45abc", b"\x65abc"):
            with self.assertRaises(relay.PasskeyProblem):
                relay.cbor_decode_start(data, 0)

    def test_a_map_whose_only_key_is_true_is_refused(self):
        self.refused(b"\xa1\xf5\x01")

    def test_an_empty_input_is_refused(self):
        self.refused(b"")

    def test_too_many_entries_are_refused(self):
        self.refused(b"\x98" + bytes([relay.CBOR_MOST_ITEMS + 1]) + b"\x00" * (relay.CBOR_MOST_ITEMS + 1))

    def test_an_input_over_the_cap_is_refused(self):
        self.refused(cbor(b"x" * relay.CBOR_MOST_BYTES))

    def test_tags_are_refused(self):
        self.refused(b"\xc1\x1a\x00\x00\x00\x01")

    def test_floating_point_numbers_are_refused(self):
        for data in (b"\xf9\x3c\x00", b"\xfa\x3f\x80\x00\x00", b"\xfb" + b"\x00" * 8):
            self.refused(data)

    def test_undefined_and_other_simple_values_are_refused(self):
        for data in (b"\xf7", b"\xf0", b"\xf8\x20"):
            self.refused(data)

    def test_reserved_lengths_are_refused(self):
        for data in (b"\x1c", b"\x1d", b"\x1e"):
            self.refused(data)

    def test_a_map_key_that_is_true_is_refused(self):
        # Python counts True as 1, so it would collide with a real key 1.
        self.refused(b"\xa2\x01\x02\xf5\x03")

    def test_a_map_key_that_is_not_a_number_or_text_is_refused(self):
        self.refused(b"\xa1\x41a\x01")
        self.refused(b"\xa1\x80\x01")

    def test_text_that_is_not_utf8_is_refused(self):
        self.refused(b"\x62\xc3\x28")


def eval_nested(depth):
    """[[...[0]...]] with `depth` lists, for the nesting test."""
    value = 0
    for _ in range(depth):
        value = [value]
    return value


class CoseKeys(unittest.TestCase):
    """cose_key(): ES256 and RS256 only, each checked."""

    def test_an_es256_key_is_taken(self):
        point = p256_point(P256_KEYS[0])
        self.assertEqual(relay.cose_key(relay.cbor_decode(p256_cose(point))), ("ES256", point))

    def test_an_rs256_key_is_taken(self):
        self.assertEqual(relay.cose_key(relay.cbor_decode(rsa_cose(*FIRST_RSA))), ("RS256", FIRST_RSA))

    def test_every_other_algorithm_is_refused(self):
        point = p256_point(P256_KEYS[0])
        x, y = point[0].to_bytes(32, "big"), point[1].to_bytes(32, "big")
        for alg in (-8, -35, -36, -37, -38, -39, -258, -259, -65535, 1, 0):
            with self.assertRaises(relay.PasskeyProblem):
                relay.cose_key({1: 2, 3: alg, -1: 1, -2: x, -3: y})

    def test_an_algorithm_written_as_true_is_refused(self):
        with self.assertRaises(relay.PasskeyProblem):
            relay.cose_key({1: 2, 3: True, -1: 1, -2: b"x" * 32, -3: b"y" * 32})

    def test_an_es256_key_on_another_curve_or_type_is_refused(self):
        x, y = (n.to_bytes(32, "big") for n in p256_point(P256_KEYS[0]))
        for bad in ({1: 2, 3: -7, -1: 2, -2: x, -3: y}, {1: 1, 3: -7, -1: 1, -2: x, -3: y},
                    {1: 2, 3: -7, -1: 1, -2: x[1:], -3: y}, {1: 2, 3: -7, -1: 1, -2: x}):
            with self.assertRaises(relay.PasskeyProblem):
                relay.cose_key(bad)

    def test_an_es256_key_whose_curve_is_written_as_true_is_refused(self):
        x, y = (n.to_bytes(32, "big") for n in p256_point(P256_KEYS[0]))
        with self.assertRaises(relay.PasskeyProblem):
            relay.cose_key({1: 2, 3: -7, -1: True, -2: x, -3: y})

    def test_an_es256_key_off_the_curve_is_refused(self):
        x, y = p256_point(P256_KEYS[0])
        with self.assertRaises(relay.PasskeyProblem):
            relay.cose_key(relay.cbor_decode(p256_cose((x, y ^ 1))))

    def test_an_rs256_key_under_2048_bits_is_refused(self):
        n, e = FIRST_RSA
        with self.assertRaises(relay.PasskeyProblem):
            relay.cose_key({1: 3, 3: -257, -1: (n >> 9).to_bytes(255, "big"), -2: b"\x01\x00\x01"})

    def test_an_rs256_key_with_an_exponent_no_rsa_key_has_is_refused(self):
        n, _ = FIRST_RSA
        for e in (b"\x01", b"\x00\x02", b"\x01\x00\x00"):
            with self.assertRaises(relay.PasskeyProblem):
                relay.cose_key({1: 3, 3: -257, -1: n.to_bytes(256, "big"), -2: e})

    def test_a_key_that_is_not_a_map_is_refused(self):
        with self.assertRaises(relay.PasskeyProblem):
            relay.cose_key([1, 2, 3])

    def test_an_rs256_key_with_an_even_modulus_is_refused(self):
        n, _ = FIRST_RSA
        with self.assertRaises(relay.PasskeyProblem):
            relay.cose_key({1: 3, 3: -257, -1: (n ^ 1).to_bytes(256, "big"), -2: b"\x01\x00\x01"})

    def test_an_rs256_key_of_4096_bits_is_taken(self):
        n = (1 << 4095) | 1
        self.assertEqual(relay.cose_key({1: 3, 3: -257, -1: n.to_bytes(512, "big"), -2: b"\x01\x00\x01"}),
                         ("RS256", (n, 65537)))

    def test_an_rs256_key_over_4096_bits_is_refused(self):
        n = (1 << 4096) | 1
        with self.assertRaises(relay.PasskeyProblem):
            relay.cose_key({1: 3, 3: -257, -1: n.to_bytes(513, "big"), -2: b"\x01\x00\x01"})

    def test_an_rs256_key_with_an_exponent_just_below_2_to_the_32_is_taken(self):
        n, _ = FIRST_RSA
        e = (1 << 32) - 1
        self.assertEqual(relay.cose_key({1: 3, 3: -257, -1: n.to_bytes(256, "big"), -2: e.to_bytes(4, "big")}),
                         ("RS256", (n, e)))

    def test_an_rs256_key_with_an_exponent_of_2_to_the_32_or_more_is_refused(self):
        n, _ = FIRST_RSA
        for e in ((1 << 32) + 1, n - 2):        # the second: a huge exponent, the most the old check let through
            with self.assertRaises(relay.PasskeyProblem):
                relay.cose_key({1: 3, 3: -257, -1: n.to_bytes(256, "big"), -2: e.to_bytes(256, "big")})


class AuthenticatorData(unittest.TestCase):
    """parse_auth_data(): the layout read strictly."""

    def made(self, cred_id, flags=UP_UV | 0x40):
        """Authenticator data carrying a new passkey with the id `cred_id`."""
        return (hashlib.sha256(RP_ID.encode()).digest() + bytes([flags]) + bytes(4) + bytes(16)
                + len(cred_id).to_bytes(2, "big") + cred_id + p256_cose(p256_point(P256_KEYS[0])))

    def test_a_new_passkeys_id_and_key_are_read(self):
        found = relay.parse_auth_data(self.made(b"abc"))
        self.assertEqual((found["cred_id"], found["key_bytes"]), (b"abc", p256_cose(p256_point(P256_KEYS[0]))))

    def test_a_passkey_id_over_1023_bytes_is_refused(self):
        self.assertEqual(relay.parse_auth_data(self.made(b"x" * 1023))["cred_id"], b"x" * 1023)
        with self.assertRaises(relay.PasskeyProblem):
            relay.parse_auth_data(self.made(b"x" * 1024))

    def test_an_empty_passkey_id_is_refused(self):
        with self.assertRaises(relay.PasskeyProblem):
            relay.parse_auth_data(self.made(b""))

    def test_authenticator_data_cut_short_is_refused(self):
        with self.assertRaises(relay.PasskeyProblem):
            relay.parse_auth_data(bytes(36))


class SmallPieces(unittest.TestCase):
    """base64url, names, the relay's public address and the recent-sign-in mark."""

    def secret(self):
        """Give the relay a signing secret of its own for this test."""
        patcher = mock.patch.object(relay, "SECRET", b"k" * 32, create=True)   # made by init_db(), which may not have run yet
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_client_data_naming_a_field_twice_is_refused(self):
        challenge = os.urandom(32)
        raw = ('{"type": "webauthn.get", "challenge": "%s", "origin": "https://evil.example", "origin": "%s"}'
               % (relay.b64url(challenge), ORIGIN)).encode()
        with self.assertRaises(relay.PasskeyProblem):
            relay.check_client_data(raw, "webauthn.get", challenge, ORIGIN)

    def test_good_client_data_is_accepted(self):
        challenge = os.urandom(32)
        raw = json.dumps({"type": "webauthn.get", "challenge": relay.b64url(challenge), "origin": ORIGIN}).encode()
        self.assertIsNone(relay.check_client_data(raw, "webauthn.get", challenge, ORIGIN))

    def test_base64url_round_trips(self):
        for data in (b"", b"\x00", b"\xff\xfe", os.urandom(33)):
            self.assertEqual(relay.from_b64url(relay.b64url(data), 64), data)

    def test_base64url_with_padding_or_other_letters_is_refused(self):
        for text in ("AA==", "A+B/", "AB C", "A", None, 7):
            with self.assertRaises(relay.PasskeyProblem):
                relay.from_b64url(text, 64)

    def test_base64url_written_another_way_for_the_same_bytes_is_refused(self):
        self.assertEqual(relay.b64url(b"\xff"), "_w")
        with self.assertRaises(relay.PasskeyProblem):
            relay.from_b64url("_x", 64)

    def test_base64url_longer_than_allowed_is_refused(self):
        with self.assertRaises(relay.PasskeyProblem):
            relay.from_b64url(relay.b64url(b"x" * 65), 64)

    def test_a_passkey_name_is_tidied_and_capped(self):
        self.assertEqual(relay.passkey_words("  Sam's\tiPhone \n\x00 "), "Sam's iPhone")
        self.assertEqual(len(relay.passkey_words("x" * 500)), relay.PASSKEY_NAME_MOST)

    def test_a_passkey_with_no_name_is_named_by_the_day_it_was_added(self):
        noon = calendar.timegm((2026, 12, 19, 12, 0, 0, 0, 0, 0))      # noon in UTC, whatever this computer's time zone
        self.assertEqual(relay.passkey_name("  ", noon), "Passkey added 19 December 2026")

    def test_the_public_address_comes_from_quietnet_relay_url(self):
        self.assertEqual(relay.passkey_site({"QUIETNET_RELAY_URL": "https://Relay.Example.com/"}),
                         ("https://relay.example.com", "relay.example.com"))

    def test_the_public_address_comes_from_railways_name_when_none_is_set(self):
        self.assertEqual(relay.passkey_site({"RAILWAY_PUBLIC_DOMAIN": "quiet.up.railway.app"}),
                         ("https://quiet.up.railway.app", "quiet.up.railway.app"))

    def test_a_port_is_kept_in_the_origin_but_not_in_the_name(self):
        self.assertEqual(relay.passkey_site({"QUIETNET_RELAY_URL": "https://relay.example.com:8443"}),
                         ("https://relay.example.com:8443", "relay.example.com"))
        self.assertEqual(relay.passkey_site({"QUIETNET_RELAY_URL": "https://relay.example.com:443"}),
                         ("https://relay.example.com", "relay.example.com"))

    def test_no_https_name_means_no_passkeys(self):
        for env in ({}, {"QUIETNET_RELAY_URL": "http://localhost:8080"}, {"QUIETNET_RELAY_URL": "https://192.168.1.5"},
                    {"RAILWAY_PUBLIC_DOMAIN": "bad name"}, {"QUIETNET_RELAY_URL": "https://-bad-.example.com"},
                    {"QUIETNET_RELAY_URL": "https://relay.example.com:99999"}):
            self.assertIsNone(relay.passkey_site(env), env)

    def test_the_hosts_own_name_from_the_request_is_never_used(self):
        # relay_address() falls back on the Host header for the install line; passkeys never do.
        self.assertEqual(relay.relay_address("evil.example", {})[0], "https://evil.example")
        self.assertIsNone(relay.passkey_site({}))

    def test_a_recent_mark_is_good_for_ten_minutes_for_its_own_session_only(self):
        self.secret()
        mark = relay.recent_mark("1.0.99.abc", 1000)
        self.assertEqual(relay.recent_time(mark, "1.0.99.abc", 1000 + relay.RECENT_SIGN_IN_SECONDS), 1000)
        self.assertIsNone(relay.recent_time(mark, "1.0.99.abc", 1001 + relay.RECENT_SIGN_IN_SECONDS))
        self.assertIsNone(relay.recent_time(mark, "1.0.99.abd", 1000))
        self.assertIsNone(relay.recent_time(mark, "1.0.99.abc", 999))

    def test_a_changed_recent_mark_is_refused(self):
        self.secret()
        mark = relay.recent_mark("1.0.99.abc", 1000)
        self.assertIsNone(relay.recent_time("1001" + mark[4:], "1.0.99.abc", 1001))

    def test_a_challenge_is_handed_back_once_and_never_after_it_runs_out(self):
        store = relay.PasskeyChallenges(10)
        store.put("in:a", {"challenge": b"1", "until": time.time() + 60})
        store.put("in:b", {"challenge": b"2", "until": 50.0})
        self.assertEqual(store.take("in:a", time.time())["challenge"], b"1")
        self.assertIsNone(store.take("in:a", time.time()))
        self.assertIsNone(store.take("in:b", 60.0))

    def test_only_so_many_challenges_are_held_and_the_oldest_go_first(self):
        store = relay.PasskeyChallenges(3)
        for i in range(5):
            store.put("in:%d" % i, {"challenge": b"x", "until": time.time() + 60})
        self.assertEqual(list(store.waiting), ["in:2", "in:3", "in:4"])


class AnOlderDatabase(unittest.TestCase):
    """The passkeys table and the handle column added to a relay.db made before them."""

    def setUp(self):
        """Point the relay at a throwaway folder for this test, and put the shared database back after."""
        self.folder = tempfile.mkdtemp(prefix="quietnet-relay-passkeys-")
        self.addCleanup(shutil.rmtree, self.folder, True)       # runs last, once its database is closed
        keep = (relay.db, relay.SECRET, relay.DATA)

        def put_back():
            """Close this test's database and restore the shared one."""
            if relay.db is not keep[0]:
                relay.db.close()
            relay.db, relay.SECRET, relay.DATA = keep
        self.addCleanup(put_back)
        relay.DATA = self.folder
        old = sqlite3.connect(os.path.join(self.folder, "relay.db"))
        old.executescript("""
            CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT UNIQUE, pw TEXT, created REAL, session_gen INTEGER DEFAULT 0);
            CREATE TABLE pis(id TEXT PRIMARY KEY, user_id INTEGER, name TEXT, token TEXT,
                code TEXT, paired INTEGER, created REAL, last_seen REAL, code_ts REAL DEFAULT 0);
            CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
            INSERT INTO users(id,email,pw,created) VALUES(1,'a@example.com','x',1.0);
        """)
        old.commit()
        old.close()

    def test_an_older_database_gains_an_empty_passkeys_table(self):
        relay.init_db()
        self.assertEqual(relay.sql("SELECT COUNT(*) FROM passkeys", one=True)[0], 0)
        self.assertEqual(relay.sql("SELECT id, email FROM users"), [(1, "a@example.com")])

    def test_an_older_account_has_no_passkey_handle_until_it_adds_a_passkey(self):
        relay.init_db()
        self.assertEqual(relay.passkey_handle(1), "")
        made = relay.passkey_handle(1, make=True)
        self.assertEqual(len(relay.from_b64url(made, 32)), 32)
        self.assertEqual(relay.passkey_handle(1, make=True), made)

    def test_starting_again_keeps_the_passkeys(self):
        relay.init_db()
        relay.sql("INSERT INTO passkeys(user_id,cred_id,public_key,alg,name,created) VALUES(1,'abc',x'00',-7,'n',1.0)",
                  commit=True)
        relay.db.close()
        relay.init_db()
        self.assertEqual(relay.sql("SELECT user_id, cred_id FROM passkeys"), [(1, "abc")])

    def test_one_passkey_id_can_be_stored_only_once(self):
        relay.init_db()
        relay.sql("INSERT INTO passkeys(user_id,cred_id,public_key,alg,created) VALUES(1,'abc',x'00',-7,1.0)", commit=True)
        with self.assertRaises(sqlite3.IntegrityError):
            relay.sql("INSERT INTO passkeys(user_id,cred_id,public_key,alg,created) VALUES(2,'abc',x'00',-7,1.0)",
                      commit=True)
        relay.db.rollback()

    def test_a_removed_passkeys_number_is_never_given_out_again(self):
        relay.init_db()
        relay.sql("INSERT INTO passkeys(user_id,cred_id,public_key,alg,created) VALUES(1,'a',x'00',-7,1.0)", commit=True)
        first = relay.sql("SELECT id FROM passkeys", one=True)[0]
        relay.sql("DELETE FROM passkeys", commit=True)
        relay.sql("INSERT INTO passkeys(user_id,cred_id,public_key,alg,created) VALUES(1,'b',x'00',-7,1.0)", commit=True)
        self.assertGreater(relay.sql("SELECT id FROM passkeys", one=True)[0], first)


# ------------------------------------------------------------------ adding a passkey

class AddingOptions(PasskeyCase):
    """POST /passkeys/begin: what the relay asks the device for."""

    def test_the_options_name_this_relay_by_its_configured_host(self):
        self.assertEqual(self.begin_adding()["rp"], {"id": RP_ID, "name": "QuietNet"})

    def test_the_options_ask_for_a_passkey_kept_on_a_device_that_checks_its_holder(self):
        self.assertEqual(self.begin_adding()["authenticatorSelection"],
                         {"residentKey": "required", "requireResidentKey": True, "userVerification": "required"})

    def test_the_options_ask_for_no_statement_about_the_devices_maker(self):
        self.assertEqual(self.begin_adding()["attestation"], "none")

    def test_the_options_ask_for_es256_then_rs256_only(self):
        self.assertEqual([p["alg"] for p in self.begin_adding()["pubKeyCredParams"]], [-7, -257])

    def test_the_challenge_is_32_random_bytes(self):
        first, second = self.begin_adding()["challenge"], self.begin_adding()["challenge"]
        self.assertEqual(len(relay.from_b64url(first, 64)), 32)
        self.assertNotEqual(first, second)

    def test_the_account_is_named_inside_the_passkey_by_a_random_handle_not_its_email(self):
        user = self.begin_adding()["user"]
        handle = relay.from_b64url(user["id"], 64)
        self.assertEqual(len(handle), 32)
        self.assertNotIn(EMAIL.encode(), handle)
        self.assertEqual((user["name"], user["displayName"]), (EMAIL, EMAIL))

    def test_the_handle_stays_the_same_for_the_account(self):
        self.assertEqual(self.begin_adding()["user"]["id"], self.begin_adding()["user"]["id"])

    def test_two_accounts_have_different_handles(self):
        self.make_account("sam@example.com")
        other = self.jar_for("sam@example.com")
        self.assertNotEqual(self.begin_adding()["user"]["id"], self.begin_adding(other)["user"]["id"])

    def test_the_options_list_the_accounts_passkeys_so_a_device_is_not_given_a_second(self):
        cred = self.added()
        self.assertEqual(self.begin_adding()["excludeCredentials"], [{"type": "public-key", "id": b64(cred)}])


class AddingAPasskey(PasskeyCase):
    """POST /passkeys/finish: a good passkey is stored, with its name."""

    def test_a_passkey_is_added_to_the_account(self):
        self.added()
        self.assertEqual(len(self.stored()), 1)

    def test_the_passkey_is_stored_as_its_id_and_public_key_with_its_count(self):
        cred = self.added()
        row = relay.sql("SELECT cred_id, alg, sign_count FROM passkeys WHERE user_id=?", (self.uid,), one=True)
        self.assertEqual(row, (b64(cred), -7, 0))
        key = relay.sql("SELECT public_key FROM passkeys", one=True)[0]
        self.assertEqual(relay.cose_key(relay.cbor_decode(bytes(key)))[0], "ES256")

    def test_the_passkey_keeps_the_name_typed(self):
        self.added(name="  Sam's   iPhone ")
        self.assertEqual(self.stored()[0][1], "Sam's iPhone")

    def test_a_passkey_with_no_name_typed_is_named_by_the_day_it_was_added(self):
        self.added(name="")
        name, created = relay.sql("SELECT name, created FROM passkeys", one=True)
        self.assertEqual(name, "Passkey added " + relay.long_date(created))

    def test_an_rs256_passkey_is_added(self):
        self.added(device=Device("RS256"))
        self.assertEqual(relay.sql("SELECT alg FROM passkeys", one=True)[0], -257)

    def test_a_passkey_with_another_kind_of_statement_from_its_maker_is_added(self):
        self.added(fmt="packed", statement={"alg": -7, "sig": b"not checked"})
        self.assertEqual(len(self.stored()), 1)

    def test_a_passkey_with_extensions_after_it_is_added(self):
        self.added(flags=UP_UV | 0x40 | 0x80, extra=cbor({"credProtect": 2}))

    def test_adding_says_so_on_the_passkeys_page(self):
        self.added()
        self.assertIn(relay.PASSKEY_DONE["added"], self.jar.get("/passkeys?done=added")[1])

    def test_adding_is_written_to_the_log(self):
        self.added()
        self.assertIn("Passkeys: account %d added passkey %d." % (self.uid, self.stored()[0][0]), self.said)

    def test_an_account_can_have_ten_passkeys(self):
        for i in range(relay.MAX_PASSKEYS_PER_ACCOUNT):
            self.added(device=Device(seed=b"%d" % i))
        self.assertEqual(len(self.stored()), relay.MAX_PASSKEYS_PER_ACCOUNT)

    def test_an_eleventh_passkey_is_refused(self):
        for i in range(relay.MAX_PASSKEYS_PER_ACCOUNT):
            self.added(device=Device(seed=b"%d" % i))
        status, answer, _ = self.jar.passkey_post("/passkeys/begin")
        self.assertEqual((status, answer), (409, {"error": relay.PASSKEYS_FULL}))

    def test_a_full_account_is_refused_even_with_a_challenge_asked_before_it_filled(self):
        options = self.begin_adding()
        for i in range(relay.MAX_PASSKEYS_PER_ACCOUNT):
            relay.sql("INSERT INTO passkeys(user_id,cred_id,public_key,alg,created) VALUES(?,?,x'00',-7,1.0)",
                      (self.uid, "id%d" % i), commit=True)
        status, answer, _ = self.jar.passkey_post("/passkeys/finish", self.device.create(options))
        self.assertEqual((status, answer), (409, {"error": relay.PASSKEYS_FULL}))

    def test_a_full_account_is_told_so_on_the_passkeys_page(self):
        for i in range(relay.MAX_PASSKEYS_PER_ACCOUNT):
            relay.sql("INSERT INTO passkeys(user_id,cred_id,public_key,alg,created) VALUES(?,?,x'00',-7,1.0)",
                      (self.uid, "id%d" % i), commit=True)
        text = self.jar.get("/passkeys")[1]
        self.assertIn(html_text(relay.PASSKEYS_FULL), text)
        self.assertNotIn('id="passkeyAdd"', text)


def html_text(words):
    """`words` as they appear on a page (escaped)."""
    return html.escape(words)


class AddingRefusals(PasskeyCase):
    """Every check on a new passkey: each refusal stores nothing and says one plain sentence."""

    def test_an_answer_made_for_signing_in_is_refused(self):
        self.refused_adding(kind="webauthn.get")

    def test_an_answer_to_another_challenge_is_refused(self):
        self.refused_adding(challenge=b64(os.urandom(32)))

    def test_an_answer_from_an_http_page_is_refused(self):
        self.refused_adding(origin="http://relay.example.com")

    def test_an_answer_from_another_website_is_refused(self):
        self.refused_adding(origin="https://relay.example.com.evil.example")

    def test_an_answer_from_another_port_is_refused(self):
        self.refused_adding(origin="https://relay.example.com:8443")

    def test_an_answer_from_inside_another_websites_frame_is_refused(self):
        self.refused_adding(cross_origin=True)

    def test_a_passkey_made_for_another_websites_name_is_refused(self):
        self.refused_adding(rp_id="evil.example")

    def test_a_passkey_made_without_the_person_present_is_refused(self):
        self.refused_adding(flags=0x04 | 0x40)

    def test_a_passkey_made_without_the_device_checking_its_holder_is_refused(self):
        self.refused_adding(flags=0x01 | 0x40)

    def test_an_answer_with_no_new_passkey_in_it_is_refused(self):
        self.refused_adding(flags=UP_UV, attested=False)

    def test_a_passkey_whose_id_is_not_the_one_the_browser_named_is_refused(self):
        self.refused_adding(named_id=b"another id")

    def test_a_passkey_id_over_1023_bytes_is_refused(self):
        self.refused_adding(cred_id=b"x" * 1024)

    def test_a_passkey_id_of_1023_bytes_is_taken(self):
        self.added(cred_id=b"x" * 1023)

    def test_a_key_of_another_algorithm_is_refused(self):
        self.refused_adding(cose=cbor({1: 1, 3: -8, -1: 6, -2: b"k" * 32}))

    def test_a_key_off_the_curve_is_refused(self):
        x, y = p256_point(P256_KEYS[0])
        self.refused_adding(cose=p256_cose((x, y ^ 1)))

    def test_an_rsa_key_under_2048_bits_is_refused(self):
        n, e = FIRST_RSA
        self.refused_adding(cose=cbor({1: 3, 3: -257, -1: (n >> 16).to_bytes(254, "big"), -2: b"\x01\x00\x01"}))

    def test_an_rsa_key_with_a_huge_exponent_is_refused(self):
        n, _ = FIRST_RSA
        self.refused_adding(cose=cbor({1: 3, 3: -257, -1: n.to_bytes(256, "big"), -2: (n - 2).to_bytes(256, "big")}))

    def test_an_rsa_key_over_4096_bits_is_refused(self):
        n = (1 << 8191) | (FIRST_RSA[0] << 1) | 1
        self.refused_adding(cose=cbor({1: 3, 3: -257, -1: n.to_bytes(1024, "big"), -2: b"\x01\x00\x01"}))

    def test_an_attestation_whose_kind_is_not_short_text_is_refused(self):
        for fmt in (7, "", "x" * 33):
            with self.subTest(fmt=fmt):
                self.refused_adding(fmt=fmt)

    def test_an_attestation_whose_statement_is_not_a_map_is_refused(self):
        self.refused_adding(statement=[])

    def test_extensions_that_are_not_a_map_are_refused(self):
        self.refused_adding(flags=UP_UV | 0x40 | 0x80, extra=cbor(["credProtect", 2]))

    def test_a_credential_whose_type_is_not_public_key_is_refused(self):
        credential = self.device.create(self.begin_adding())
        credential["type"] = "password"
        status, answer, _ = self.jar.passkey_post("/passkeys/finish", credential)
        self.assertEqual((status, answer), (400, {"error": relay.PASSKEY_NOT_ADDED}))
        self.assertEqual(self.stored(), [])

    def test_a_credential_whose_id_is_not_its_raw_id_is_refused(self):
        credential = self.device.create(self.begin_adding())
        credential["id"] = b64(b"another id")
        status, answer, _ = self.jar.passkey_post("/passkeys/finish", credential)
        self.assertEqual((status, answer), (400, {"error": relay.PASSKEY_NOT_ADDED}))
        self.assertEqual(self.stored(), [])

    def test_an_attestation_object_with_more_than_its_three_parts_is_refused(self):
        self.refused_adding(more={"authData2": b"x"})

    def test_a_statement_of_kind_none_that_carries_something_is_refused(self):
        self.refused_adding(statement={"sig": b"x"})

    def test_spare_bytes_after_the_authenticator_data_are_refused(self):
        self.refused_adding(extra=b"\x00")

    def test_a_passkey_already_on_this_account_is_refused(self):
        self.added(cred_id=b"the same id")
        status, answer = self.add(device=Device(seed=b"two"), cred_id=b"the same id")
        self.assertEqual((status, answer), (409, {"error": relay.PASSKEY_TAKEN}))
        self.assertEqual(len(self.stored()), 1)

    def test_a_passkey_already_on_another_account_is_refused(self):
        self.make_account("sam@example.com")
        other = self.jar_for("sam@example.com")
        self.added(jar=other, cred_id=b"the same id")
        status, answer = self.add(device=Device(seed=b"two"), cred_id=b"the same id")
        self.assertEqual((status, answer), (409, {"error": relay.PASSKEY_TAKEN}))
        self.assertEqual(self.stored(), [])

    def test_a_challenge_is_answered_once_only(self):
        options = self.begin_adding()
        first = self.device.create(options)
        self.assertEqual(self.jar.passkey_post("/passkeys/finish", first)[0], 200)
        again = self.device.create(options, cred_id=b"a second id")
        status, answer, _ = self.jar.passkey_post("/passkeys/finish", again)
        self.assertEqual((status, answer), (400, {"error": relay.PASSKEY_TOO_LATE}))

    def test_a_refused_answer_uses_up_its_challenge(self):
        options = self.begin_adding()
        self.jar.passkey_post("/passkeys/finish", self.device.create(options, origin="https://evil.example"))
        status, answer, _ = self.jar.passkey_post("/passkeys/finish", self.device.create(options))
        self.assertEqual((status, answer), (400, {"error": relay.PASSKEY_TOO_LATE}))

    def test_a_challenge_more_than_five_minutes_old_is_refused(self):
        options = self.begin_adding()
        relay.passkey_challenges.waiting["add:%d" % self.uid]["until"] = time.time() - 1
        status, answer, _ = self.jar.passkey_post("/passkeys/finish", self.device.create(options))
        self.assertEqual((status, answer), (400, {"error": relay.PASSKEY_TOO_LATE}))
        self.assertEqual(self.stored(), [])

    def test_a_challenge_is_kept_for_five_minutes(self):
        self.begin_adding()
        left = relay.passkey_challenges.waiting["add:%d" % self.uid]["until"] - time.time()
        self.assertTrue(290 < left <= 300, left)

    def test_a_challenge_asked_by_another_browser_of_the_same_account_is_refused(self):
        other = self.another_session()
        options = self.begin_adding(other)
        status, answer, _ = self.jar.passkey_post("/passkeys/finish", self.device.create(options))
        self.assertEqual((status, answer), (400, {"error": relay.PASSKEY_TOO_LATE}))

    def test_a_challenge_asked_for_another_account_is_refused(self):
        self.make_account("sam@example.com")
        other = self.jar_for("sam@example.com")
        options = self.begin_adding(other)
        status, answer, _ = self.jar.passkey_post("/passkeys/finish", self.device.create(options))
        self.assertEqual((status, answer), (400, {"error": relay.PASSKEY_TOO_LATE}))
        self.assertEqual(relay.sql("SELECT COUNT(*) FROM passkeys", one=True)[0], 0)

    def test_a_credential_that_is_not_json_is_refused(self):
        self.begin_adding()
        status, answer, _ = self.jar.passkey_post("/passkeys/finish", {"type": "public-key", "id": 7})
        self.assertEqual((status, answer), (400, {"error": relay.PASSKEY_NOT_ADDED}))

    def test_json_nested_too_deep_is_refused_plainly(self):
        self.begin_adding()
        status, text, _ = self.jar.post("/passkeys/finish", raw="[" * 8000 + "]" * 8000, headers=dict(
            SAME_PAGE, **{"Content-Type": "application/json"}))
        self.assertEqual((status, json.loads(text)), (400, {"error": relay.PASSKEY_NOT_ADDED}))

    def test_a_refusal_is_logged_with_its_reason(self):
        self.refused_adding(origin="https://evil.example")
        self.assertIn("Passkeys: account %d's new passkey was refused: client data from a page that is not this "
                      "relay's own https address." % self.uid, self.said)

    def test_a_refusals_log_line_holds_nothing_secret(self):
        options = self.begin_adding()
        credential = self.device.create(options, rp_id="evil.example")
        self.jar.passkey_post("/passkeys/finish", credential)
        logged = "\n".join(self.said)
        for secret in [options["challenge"], options["user"]["id"], credential["id"]] + list(self.jar.cookies.values()):
            self.assertNotIn(secret, logged)


class AddingNeedsARecentSignIn(PasskeyCase):
    """Adding a passkey needs a sign-in (password or passkey) in the last ten minutes."""

    def test_adding_without_a_recent_sign_in_is_refused_and_asks_for_the_password(self):
        self.not_recent()
        status, answer, _ = self.jar.passkey_post("/passkeys/begin")
        self.assertEqual((status, answer), (403, {"error": relay.NEEDS_RECENT_ADD, "again": True}))

    def test_finishing_without_a_recent_sign_in_is_refused(self):
        options = self.begin_adding()
        self.not_recent()
        status, answer, _ = self.jar.passkey_post("/passkeys/finish", self.device.create(options))
        self.assertEqual((status, answer), (403, {"error": relay.NEEDS_RECENT_ADD, "again": True}))
        self.assertEqual(self.stored(), [])

    def test_a_sign_in_more_than_ten_minutes_ago_is_not_recent(self):
        session = self.jar.cookies["qn_session"]
        self.jar.cookies["qn_recent"] = relay.recent_mark(session, time.time() - relay.RECENT_SIGN_IN_SECONDS - 5)
        self.assertEqual(self.jar.passkey_post("/passkeys/begin")[0], 403)

    def test_a_recent_mark_from_another_session_does_not_count(self):
        other = self.another_session()
        self.jar.cookies["qn_recent"] = other.cookies["qn_recent"]
        self.assertEqual(self.jar.passkey_post("/passkeys/begin")[0], 403)

    def test_the_recent_mark_is_a_cookie_scripts_cannot_read_that_lasts_ten_minutes(self):
        flags = self.jar.flags["qn_recent"]
        self.assertIn("HttpOnly", flags)
        self.assertIn("SameSite=Lax", flags)
        self.assertRegex(flags, r"Max-Age=(599|600)\b")

    def test_the_passkeys_page_asks_for_the_password_when_the_sign_in_is_not_recent(self):
        self.not_recent()
        text = self.jar.get("/passkeys")[1]
        self.assertIn('action="/passkeys/confirm"', text)
        self.assertNotIn('id="passkeyAdd"', text)

    def test_the_passkeys_page_offers_adding_after_a_recent_sign_in(self):
        text = self.jar.get("/passkeys")[1]
        self.assertIn('id="passkeyAdd"', text)
        self.assertNotIn('action="/passkeys/confirm"', text)

    def test_the_password_given_again_allows_adding(self):
        self.not_recent()
        status, _, r = self.jar.post("/passkeys/confirm", form={"password": PASSWORD})
        self.assertEqual((status, r.getheader("Location")), (303, "/passkeys"))
        self.added()

    def test_a_wrong_password_given_again_does_not_allow_adding(self):
        self.not_recent()
        status, text, _ = self.jar.post("/passkeys/confirm", form={"password": "not it at all"})
        self.assertEqual(status, 200)
        self.assertIn("Wrong password.", text)
        self.assertEqual(self.jar.passkey_post("/passkeys/begin")[0], 403)

    def test_a_wrong_password_given_again_is_counted_like_a_wrong_sign_in(self):
        self.not_recent()
        self.jar.post("/passkeys/confirm", form={"password": "not it at all"})
        self.assertEqual(len(relay.throttle.failures.get("login-known:" + EMAIL, [])), 1)   # it signed in here before

    def test_giving_the_password_again_at_the_sign_in_limit_is_refused_as_too_many(self):
        self.not_recent()
        for _ in range(relay.LOGIN_LIMIT_KNOWN_BROWSER[0]):     # this browser signed in here before
            relay.throttle.fail("login-known:" + EMAIL)
        status, text, _ = self.jar.post("/passkeys/confirm", form={"password": PASSWORD})
        self.assertEqual(status, 429)
        self.assertIn(html_text(relay.TOO_MANY), text)
        self.assertNotIn("Wrong password.", text)

    def test_signing_in_with_a_passkey_counts_as_a_recent_sign_in(self):
        self.added()
        status, _, jar = self.sign_in()
        self.assertEqual(status, 200)
        self.begin_adding(jar)

    def test_adding_when_signed_out_is_refused(self):
        status, answer, _ = Jar(self.port).passkey_post("/passkeys/begin")
        self.assertEqual((status, answer), (403, {"error": relay.NOT_SIGNED_IN_ANY_MORE}))


# ------------------------------------------------------------------ signing in with a passkey

class SigningIn(PasskeyCase):
    """POST /login/passkey/begin and /login/passkey/finish: a good answer signs in as a password does."""

    def setUp(self):
        """Add one passkey from the device."""
        super().setUp()
        self.added()

    def test_a_passkey_signs_in(self):
        status, reply, jar = self.sign_in()
        self.assertEqual((status, reply), (200, {"ok": True, "go": "/"}))
        self.assertIn("Your QuietNets", jar.get("/")[1])

    def test_a_passkey_sign_in_sets_the_same_cookies_as_a_password(self):
        _, _, jar = self.sign_in()
        self.assertEqual(sorted(jar.cookies), ["qn_known", "qn_recent", "qn_session"])
        self.assertEqual(relay.read_session(jar.cookies["qn_session"]), self.uid)

    def test_an_rs256_passkey_signs_in(self):
        device = Device("RS256", seed=b"rsa")
        self.added(device=device)
        self.assertEqual(self.sign_in(device=device)[0], 200)

    def test_signing_in_notes_when_the_passkey_was_last_used(self):
        self.sign_in()
        self.assertGreater(relay.sql("SELECT last_used FROM passkeys", one=True)[0], time.time() - 60)

    def test_the_passkeys_page_says_when_a_passkey_was_last_used(self):
        self.sign_in()
        used = relay.sql("SELECT last_used FROM passkeys", one=True)[0]
        self.assertIn("Last used " + relay.long_date(used), self.jar.get("/passkeys")[1])

    def test_the_sign_in_options_name_no_account(self):
        options = self.begin_signing_in(Jar(self.port))
        self.assertEqual(options["allowCredentials"], [])
        self.assertEqual((options["rpId"], options["userVerification"]), (RP_ID, "required"))
        self.assertNotIn(EMAIL, json.dumps(options))

    def test_the_pre_login_cookie_is_httponly_samesite_lax_and_lasts_five_minutes(self):
        jar = Jar(self.port)
        self.begin_signing_in(jar)
        flags = jar.flags["qn_passkey"]
        for part in ("HttpOnly", "SameSite=Lax", "Path=/"):
            self.assertIn(part, flags)
        self.assertRegex(flags, r"Max-Age=300\b")

    def test_the_pre_login_cookie_is_cleared_once_answered(self):
        _, _, jar = self.sign_in()
        self.assertNotIn("qn_passkey", jar.cookies)
        self.assertIn("Max-Age=0", jar.flags["qn_passkey"])

    def test_signing_in_is_written_to_no_log_line_with_anything_secret(self):
        _, _, jar = self.sign_in()
        logged = "\n".join(self.said)
        for secret in list(jar.cookies.values()) + [b64(list(self.device.passkeys)[0])]:
            self.assertNotIn(secret, logged)

    def test_a_passkey_shared_between_devices_that_always_says_0_signs_in_again(self):
        self.assertEqual(self.sign_in(count=0)[0], 200)
        self.assertEqual(self.sign_in(count=0)[0], 200)

    def test_a_sign_count_that_goes_up_is_accepted_and_kept(self):
        self.assertEqual(self.sign_in(count=5)[0], 200)
        self.assertEqual(self.sign_in(count=6)[0], 200)
        self.assertEqual(relay.sql("SELECT sign_count FROM passkeys", one=True)[0], 6)

    def test_a_browser_that_sends_no_user_handle_still_signs_in(self):
        jar = Jar(self.port)
        answer = self.device.get(self.begin_signing_in(jar))
        answer["response"]["userHandle"] = None
        self.assertEqual(jar.passkey_post("/login/passkey/finish", answer)[0], 200)

    def test_the_password_still_signs_in_with_a_passkey_added(self):
        jar = Jar(self.port)
        status, _, r = jar.post("/login", form={"email": EMAIL, "password": PASSWORD})
        self.assertEqual((status, r.getheader("Location")), (303, "/"))

    def test_a_second_account_signs_in_with_its_own_passkey_to_its_own_account(self):
        sam = self.make_account("sam@example.com")
        device = Device(seed=b"sam")
        self.added(jar=self.jar_for("sam@example.com"), device=device)
        _, _, jar = self.sign_in(device=device)
        self.assertEqual(relay.read_session(jar.cookies["qn_session"]), sam)


class PersonGivenAccess(PasskeyCase):
    """Someone the owner gave access to a QuietNet (pi_people) has passkeys of their own, and only
    their own: the access is to the Pi, never to the owner's account."""

    def setUp(self):
        """The owner (this test's account) pairs a Pi, adds a passkey, and gives sam access to the Pi;
        sam adds a passkey of his own."""
        super().setUp()
        self.added(name="Owner's phone")
        self.pid, _ = self.paired_pi(self.jar)
        self.sam = self.make_account("sam@example.com")
        relay.sql("INSERT INTO pi_people(pi_id,user_id,added_by,added_at) VALUES(?,?,?,?)",
                  (self.pid, self.sam, self.uid, time.time()), commit=True)
        self.sam_jar = self.jar_for("sam@example.com")
        self.sam_device = Device(seed=b"sam")
        self.added(jar=self.sam_jar, device=self.sam_device, name="Sam's phone")
        self.owners = self.stored()[0][0]

    def test_sam_has_been_given_access_to_the_owners_pi(self):
        self.assertIsNotNone(relay.reachable_pi(self.sam, self.pid))

    def test_a_person_given_access_signs_in_with_their_own_passkey_to_their_own_account(self):
        _, _, jar = self.sign_in(device=self.sam_device)
        self.assertEqual(relay.read_session(jar.cookies["qn_session"]), self.sam)

    def test_a_person_given_access_sees_only_their_own_passkeys(self):
        text = self.sam_jar.get("/passkeys")[1]
        self.assertIn(html_text("Sam's phone"), text)
        self.assertNotIn(html_text("Owner's phone"), text)

    def test_a_person_given_access_cannot_rename_the_owners_passkey(self):
        status, _, _ = self.sam_jar.post("/passkeys/rename", form={"passkey": self.owners, "name": "Mine now"})
        self.assertEqual(status, 404)
        self.assertEqual(self.stored()[0][1], "Owner's phone")

    def test_a_person_given_access_cannot_remove_the_owners_passkey(self):
        status, _, _ = self.sam_jar.post("/passkeys/remove", form={"passkey": self.owners, "sure": "yes"})
        self.assertEqual(status, 404)
        self.assertEqual(len(self.stored()), 1)


class SigningInRefusals(PasskeyCase):
    """Every check on a passkey sign-in: each refusal signs nobody in and says the same one sentence."""

    def setUp(self):
        """Add one passkey from the device."""
        super().setUp()
        self.added()

    def test_an_answer_made_for_adding_a_passkey_is_refused(self):
        self.refused_sign_in(kind="webauthn.create")

    def test_an_answer_to_another_challenge_is_refused(self):
        self.refused_sign_in(challenge=b64(os.urandom(32)))

    def test_an_answer_from_an_http_page_is_refused(self):
        self.refused_sign_in(origin="http://relay.example.com")

    def test_an_answer_from_another_website_is_refused(self):
        self.refused_sign_in(origin="https://evil.example")

    def test_an_answer_from_inside_another_websites_frame_is_refused(self):
        self.refused_sign_in(cross_origin=True)

    def test_an_answer_for_another_websites_name_is_refused(self):
        self.refused_sign_in(rp_id="evil.example")

    def test_an_answer_without_the_person_present_is_refused(self):
        self.refused_sign_in(flags=0x04)

    def test_an_answer_without_the_device_checking_its_holder_is_refused(self):
        self.refused_sign_in(flags=0x01)

    def test_an_answer_carrying_a_new_passkey_is_refused(self):
        cred_id = list(self.device.passkeys)[0]
        made = bytes(16) + len(cred_id).to_bytes(2, "big") + cred_id + p256_cose(p256_point(P256_KEYS[0]))
        self.refused_sign_in(flags=UP_UV | 0x40, extra=made)

    def test_a_passkey_on_no_account_is_refused(self):
        device = Device(seed=b"stranger")
        device.create(self.begin_adding())          # made, but never sent to the relay
        self.refused_sign_in(device=device)

    def test_a_user_handle_of_another_account_is_refused(self):
        self.make_account("sam@example.com")
        sams = relay.from_b64url(self.begin_adding(self.jar_for("sam@example.com"))["user"]["id"], 64)
        self.refused_sign_in(handle=sams)

    def test_a_signature_over_something_else_is_refused(self):
        self.refused_sign_in(signed_extra=b"x")

    def test_a_signature_with_a_bit_changed_is_refused(self):
        jar = Jar(self.port)
        options = self.begin_signing_in(jar)
        answer = self.device.get(options)
        signature = relay.from_b64url(answer["response"]["signature"], 1024)
        answer["response"]["signature"] = b64(flip(signature))
        status, reply, _ = jar.passkey_post("/login/passkey/finish", answer)
        self.assertEqual((status, reply), (400, {"error": relay.PASSKEY_SIGN_IN_FAILED}))

    def test_a_signature_by_another_key_is_refused(self):
        other = Device(seed=b"other")
        other.create(self.begin_adding())
        theirs = list(other.passkeys.values())[0]["key"]
        ours = list(self.device.passkeys)[0]
        self.device.passkeys[ours]["key"] = theirs
        self.refused_sign_in()

    def test_a_sign_count_that_goes_backwards_is_refused(self):
        self.assertEqual(self.sign_in(count=7)[0], 200)
        self.refused_sign_in(count=6)

    def test_a_sign_count_that_stands_still_above_0_is_refused(self):
        self.assertEqual(self.sign_in(count=7)[0], 200)
        self.refused_sign_in(count=7)

    def test_a_sign_count_of_0_after_one_above_0_is_refused(self):
        self.assertEqual(self.sign_in(count=7)[0], 200)
        self.refused_sign_in(count=0)

    def test_a_sign_count_that_goes_backwards_is_logged_as_a_possible_copy(self):
        self.sign_in(count=7)
        self.refused_sign_in(count=6)
        self.assertTrue(any("went backwards" in line and "(6 after 7)" in line for line in self.said), self.said)

    def test_a_refused_sign_count_is_not_stored(self):
        self.sign_in(count=7)
        self.refused_sign_in(count=6)
        self.assertEqual(relay.sql("SELECT sign_count FROM passkeys", one=True)[0], 7)

    def test_an_answer_is_used_once_only(self):
        jar = Jar(self.port)
        options = self.begin_signing_in(jar)
        answer = self.device.get(options)
        held = jar.cookies["qn_passkey"]
        self.assertEqual(jar.passkey_post("/login/passkey/finish", answer)[0], 200)
        again = Jar(self.port)
        again.cookies["qn_passkey"] = held
        status, reply, _ = again.passkey_post("/login/passkey/finish", answer)
        self.assertEqual((status, reply), (400, {"error": relay.PASSKEY_SIGN_IN_FAILED}))

    def test_an_answer_without_the_pre_login_cookie_is_refused(self):
        jar = Jar(self.port)
        answer = self.device.get(self.begin_signing_in(jar))
        del jar.cookies["qn_passkey"]
        status, reply, _ = jar.passkey_post("/login/passkey/finish", answer)
        self.assertEqual((status, reply), (400, {"error": relay.PASSKEY_SIGN_IN_FAILED}))

    def test_an_answer_with_another_browsers_pre_login_cookie_is_refused(self):
        mine, theirs = Jar(self.port), Jar(self.port)
        options = self.begin_signing_in(mine)
        self.begin_signing_in(theirs)
        mine.cookies["qn_passkey"] = theirs.cookies["qn_passkey"]
        status, reply, _ = mine.passkey_post("/login/passkey/finish", self.device.get(options))
        self.assertEqual((status, reply), (400, {"error": relay.PASSKEY_SIGN_IN_FAILED}))

    def test_a_challenge_more_than_five_minutes_old_is_refused(self):
        jar = Jar(self.port)
        options = self.begin_signing_in(jar)
        relay.passkey_challenges.waiting["in:" + jar.cookies["qn_passkey"]]["until"] = time.time() - 1
        status, reply, _ = jar.passkey_post("/login/passkey/finish", self.device.get(options))
        self.assertEqual((status, reply), (400, {"error": relay.PASSKEY_SIGN_IN_FAILED}))

    def test_a_refused_answer_uses_up_its_challenge(self):
        jar = Jar(self.port)
        options = self.begin_signing_in(jar)
        held = jar.cookies["qn_passkey"]
        jar.passkey_post("/login/passkey/finish", self.device.get(options, origin="https://evil.example"))
        jar.cookies["qn_passkey"] = held
        status, _, _ = jar.passkey_post("/login/passkey/finish", self.device.get(options))
        self.assertEqual(status, 400)

    def test_a_removed_passkey_no_longer_signs_in(self):
        relay.sql("DELETE FROM passkeys", commit=True)
        self.refused_sign_in()

    def test_a_refusal_is_logged_with_its_reason(self):
        self.refused_sign_in(origin="https://evil.example")
        self.assertIn("Passkeys: a sign-in with a passkey was refused: client data from a page that is not this "
                      "relay's own https address.", self.said)

    def test_a_refusals_log_line_holds_nothing_secret(self):
        jar = Jar(self.port)
        options = self.begin_signing_in(jar)
        token = jar.cookies["qn_passkey"]
        answer = self.device.get(options, signed_extra=b"x")
        jar.passkey_post("/login/passkey/finish", answer)
        logged = "\n".join(self.said)
        for secret in (options["challenge"], token, answer["id"], answer["response"]["signature"],
                       answer["response"]["userHandle"]):
            self.assertNotIn(secret, logged)


class SigningInIsCounted(PasskeyCase):
    """Failed passkey sign-ins are counted and capped like wrong passwords."""

    def setUp(self):
        """Add one passkey from the device."""
        super().setUp()
        self.added()

    def test_a_failed_passkey_sign_in_is_counted_per_address_and_overall(self):
        self.refused_sign_in(kind="webauthn.create")
        self.assertEqual((len(relay.throttle.failures["passkey-from:127.0.0.1"]),
                          len(relay.throttle.failures["passkey"])), (1, 1))

    def test_a_good_passkey_sign_in_is_not_counted_as_a_failure(self):
        self.sign_in()
        self.assertNotIn("passkey", relay.throttle.failures)

    def test_failures_from_one_address_up_to_the_limit_stop_even_a_good_answer(self):
        for _ in range(relay.PASSKEY_LIMIT_PER_ADDRESS[0]):
            relay.throttle.fail("passkey-from:127.0.0.1")
        jar = Jar(self.port)
        status, reply, _ = jar.passkey_post("/login/passkey/begin")
        self.assertEqual((status, reply), (429, {"error": relay.TOO_MANY}))

    def test_a_good_answer_is_refused_once_the_limit_is_reached_after_it_was_asked(self):
        jar = Jar(self.port)
        options = self.begin_signing_in(jar)
        for _ in range(relay.PASSKEY_LIMIT_PER_ADDRESS[0]):
            relay.throttle.fail("passkey-from:127.0.0.1")
        status, reply, _ = jar.passkey_post("/login/passkey/finish", self.device.get(options))
        self.assertEqual((status, reply), (429, {"error": relay.TOO_MANY}))
        self.assertNotIn("qn_session", jar.cookies)

    def test_failures_from_everyone_together_up_to_the_limit_stop_every_address(self):
        self.limit("PASSKEY_LIMIT_OVERALL", (3, 900))
        for _ in range(3):
            relay.throttle.fail("passkey")
        status, reply, _ = Jar(self.port).passkey_post("/login/passkey/begin", headers={"X-Forwarded-For": "203.0.113.9"})
        self.assertEqual((status, reply), (429, {"error": relay.TOO_MANY}))

    def test_an_answer_with_no_challenge_waiting_is_counted_for_its_address_only(self):
        status, reply, _ = Jar(self.port).passkey_post("/login/passkey/finish", {})
        self.assertEqual((status, reply), (400, {"error": relay.PASSKEY_SIGN_IN_FAILED}))
        self.assertEqual(len(relay.throttle.failures["passkey-from:127.0.0.1"]), 1)
        self.assertNotIn("passkey", relay.throttle.failures)

    def test_strangers_answering_with_no_challenge_from_many_addresses_do_not_stop_passkey_sign_ins(self):
        for n in range(15):
            for _ in range(relay.PASSKEY_LIMIT_PER_ADDRESS[0]):
                Jar(self.port).passkey_post("/login/passkey/finish", {},
                                            headers={"X-Forwarded-For": "2001:db8:%x::1" % n})
        self.assertEqual(self.sign_in()[0], 200)

    def test_a_browser_that_signed_in_here_before_passes_the_shared_limit(self):
        self.limit("PASSKEY_LIMIT_OVERALL", (3, 900))
        for _ in range(3):
            relay.throttle.fail("passkey")
        status, reply, _ = self.sign_in(jar=self.jar)      # signed in here with the password, so it has the marker
        self.assertEqual((status, reply), (200, {"ok": True, "go": "/"}))

    def test_a_browser_signed_in_to_any_account_here_passes_the_shared_limit(self):
        self.limit("PASSKEY_LIMIT_OVERALL", (3, 900))
        for _ in range(3):
            relay.throttle.fail("passkey")
        self.make_account("stranger@example.com")       # an account of their own, with no passkey
        jar = self.jar_for("stranger@example.com")
        status, _, _ = jar.passkey_post("/login/passkey/begin")
        self.assertEqual(status, 200)

    def test_a_browser_that_signed_in_here_before_is_still_held_to_its_addresss_limit(self):
        for _ in range(relay.PASSKEY_LIMIT_PER_ADDRESS[0]):
            relay.throttle.fail("passkey-from:127.0.0.1")
        status, reply, _ = self.jar.passkey_post("/login/passkey/begin")
        self.assertEqual((status, reply), (429, {"error": relay.TOO_MANY}))

    def test_a_made_up_signed_in_before_marker_does_not_pass_the_shared_limit(self):
        self.limit("PASSKEY_LIMIT_OVERALL", (3, 900))
        for _ in range(3):
            relay.throttle.fail("passkey")
        jar = Jar(self.port)
        jar.cookies["qn_known"] = "%d.%s" % (self.uid, "0" * 32)
        status, reply, _ = jar.passkey_post("/login/passkey/begin")
        self.assertEqual((status, reply), (429, {"error": relay.TOO_MANY}))

    def test_failures_from_another_address_do_not_stop_this_one(self):
        for _ in range(relay.PASSKEY_LIMIT_PER_ADDRESS[0]):
            relay.throttle.fail("passkey-from:203.0.113.9")
        self.assertEqual(self.sign_in()[0], 200)

    def test_every_sign_in_begun_is_counted_and_capped_per_address(self):
        for _ in range(relay.PASSKEY_TRIES_PER_ADDRESS[0]):
            relay.throttle.fail("passkey-tries-from:127.0.0.1")
        status, reply, _ = Jar(self.port).passkey_post("/login/passkey/begin")
        self.assertEqual((status, reply), (429, {"error": relay.TOO_MANY}))

    def test_beginning_a_sign_in_is_counted(self):
        self.begin_signing_in(Jar(self.port))
        self.assertEqual(len(relay.throttle.failures["passkey-tries-from:127.0.0.1"]), 1)

    def test_the_sign_in_challenges_held_are_capped(self):
        self.limit("passkey_challenges", relay.PasskeyChallenges(3))
        for _ in range(5):
            self.begin_signing_in(Jar(self.port))
        self.assertEqual(len(relay.passkey_challenges.waiting), 3)


# ------------------------------------------------------------------ managing passkeys

class Managing(PasskeyCase):
    """The Passkeys page: listing, renaming and removing an account's own passkeys."""

    def setUp(self):
        """Add one passkey from the device."""
        super().setUp()
        self.added(name="Kitchen tablet")

    def remove(self, jar=None, number=None, sure=True):
        """Press Remove (and Yes, if `sure`) for a passkey. Returns (status, page, answer)."""
        form = {"passkey": number if number is not None else self.number()}
        if sure:
            form["sure"] = "yes"
        return (jar or self.jar).post("/passkeys/remove", form=form)

    def test_the_passkeys_page_lists_the_accounts_passkeys(self):
        text = self.jar.get("/passkeys")[1]
        created = relay.sql("SELECT created FROM passkeys", one=True)[0]
        self.assertIn("Kitchen tablet", text)
        self.assertIn("Added " + relay.long_date(created) + ". Not used to sign in yet.", text)

    def test_a_passkeys_name_is_escaped_on_the_page(self):
        relay.sql("UPDATE passkeys SET name=?", ('<script>alert("x")</script>',), commit=True)
        text = self.jar.get("/passkeys")[1]
        self.assertNotIn('<script>alert', text)
        self.assertIn("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;", text)

    def test_the_passkeys_page_needs_a_sign_in(self):
        status, _, r = Jar(self.port).get("/passkeys")
        self.assertEqual((status, r.getheader("Location")), (303, "/login"))

    def test_the_page_lists_no_other_accounts_passkeys(self):
        self.make_account("sam@example.com")
        self.assertNotIn("Kitchen tablet", self.jar_for("sam@example.com").get("/passkeys")[1])

    def test_the_home_page_links_to_the_passkeys_page(self):
        text = self.jar.get("/")[1]
        self.assertIn('href="/passkeys"', text)
        self.assertIn("1 passkey.", text)

    def test_a_passkey_is_renamed(self):
        status, _, r = self.jar.post("/passkeys/rename", form={"passkey": self.number(), "name": "Sam's laptop"})
        self.assertEqual((status, r.getheader("Location")), (303, "/passkeys?done=renamed"))
        self.assertEqual(self.stored()[0][1], "Sam's laptop")

    def test_renaming_to_nothing_keeps_the_name(self):
        self.jar.post("/passkeys/rename", form={"passkey": self.number(), "name": "   "})
        self.assertEqual(self.stored()[0][1], "Kitchen tablet")

    def test_another_accounts_passkey_cannot_be_renamed(self):
        self.make_account("sam@example.com")
        status, text, _ = self.jar_for("sam@example.com").post(
            "/passkeys/rename", form={"passkey": self.number(), "name": "Mine now"})
        self.assertEqual(status, 404)
        self.assertIn(html_text(relay.NO_SUCH_PASSKEY), text)
        self.assertEqual(self.stored()[0][1], "Kitchen tablet")

    def test_removing_asks_first_and_removes_nothing(self):
        status, text, _ = self.remove(sure=False)
        self.assertEqual(status, 200)
        self.assertIn("Remove the passkey Kitchen tablet?", text)
        self.assertIn('name="sure" value="yes"', text)
        self.assertEqual(len(self.stored()), 1)

    def test_a_passkey_is_removed_once_confirmed(self):
        status, _, r = self.remove()
        self.assertEqual((status, r.getheader("Location")), (303, "/passkeys?done=removed"))
        self.assertEqual(self.stored(), [])

    def test_the_last_passkey_can_be_removed_and_the_password_still_signs_in(self):
        self.remove()
        jar = Jar(self.port)
        status, _, r = jar.post("/login", form={"email": EMAIL, "password": PASSWORD})
        self.assertEqual((status, r.getheader("Location")), (303, "/"))

    def test_removing_needs_a_recent_sign_in(self):
        self.not_recent()
        status, text, _ = self.remove()
        self.assertEqual(status, 403)
        self.assertIn(html_text(relay.NEEDS_RECENT_REMOVE), text)
        self.assertIn('action="/passkeys/confirm"', text)
        self.assertEqual(len(self.stored()), 1)

    def test_another_accounts_passkey_cannot_be_removed(self):
        self.make_account("sam@example.com")
        status, text, _ = self.remove(jar=self.jar_for("sam@example.com"))
        self.assertEqual(status, 404)
        self.assertEqual(len(self.stored()), 1)

    def test_another_accounts_passkey_is_answered_as_one_that_does_not_exist(self):
        self.make_account("sam@example.com")
        sam = self.jar_for("sam@example.com")
        theirs = self.remove(jar=sam)
        nobodys = self.remove(jar=sam, number=self.number() + 1000)
        self.assertEqual((theirs[0], theirs[1]), (nobodys[0], nobodys[1]))
        self.assertNotIn("Kitchen tablet", theirs[1])

    def test_removing_signs_the_account_out_of_its_other_browsers(self):
        other = self.jar_for(EMAIL)
        self.remove()
        self.assertEqual(other.get("/")[0], 303)

    def test_removing_keeps_this_browser_signed_in(self):
        self.remove()
        status, text, _ = self.jar.get("/passkeys?done=removed")
        self.assertEqual(status, 200)
        self.assertIn(relay.PASSKEY_DONE["removed"], text)

    def test_removing_does_not_make_the_sign_in_recent_again(self):
        session = self.jar.cookies["qn_session"]
        proved = int(time.time()) - 300
        self.jar.cookies["qn_recent"] = relay.recent_mark(session, proved)
        self.remove()
        after = relay.recent_time(self.jar.cookies["qn_recent"], self.jar.cookies["qn_session"], time.time())
        self.assertEqual(after, proved)

    def test_removing_is_written_to_the_log(self):
        number = self.number()
        self.remove()
        self.assertIn("Passkeys: account %d removed passkey %d; its other sessions were ended." % (self.uid, number),
                      self.said)

    def test_a_removed_passkey_can_be_added_again(self):
        cred = list(self.device.passkeys)[0]
        self.remove()
        self.added(device=Device(seed=b"again"), cred_id=cred)

    def test_a_form_from_another_website_cannot_remove_a_passkey(self):
        status, _, _ = self.jar.post("/passkeys/remove", form={"passkey": self.number(), "sure": "yes"},
                                     headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(status, 403)
        self.assertEqual(len(self.stored()), 1)


# ------------------------------------------------------------------ the posts, the script and the headers

class PasskeyPosts(PasskeyCase):
    """The passkey posts take JSON from the relay's own page only, and not too much of it."""

    def test_a_post_that_is_not_json_is_refused(self):
        status, text, _ = self.jar.post("/passkeys/begin", form={"x": "1"}, headers=SAME_PAGE)
        self.assertEqual((status, json.loads(text)), (415, {"error": relay.PASSKEY_NOT_OURS}))

    def test_a_post_from_another_website_is_refused(self):
        for site in ("cross-site", "same-site", "none"):
            status, answer, _ = self.jar.passkey_post("/passkeys/begin", headers={"Sec-Fetch-Site": site})
            self.assertEqual((status, answer), (403, {"error": relay.PASSKEY_NOT_OURS}), site)

    def test_a_post_naming_another_origin_is_refused(self):
        for origin in ("https://evil.example", "http://relay.example.com", "null"):
            status, answer, _ = self.jar.passkey_post("/login/passkey/begin",
                                                      headers={"Origin": origin, "Sec-Fetch-Site": ""})
            self.assertEqual((status, answer), (403, {"error": relay.PASSKEY_NOT_OURS}), origin)

    def test_a_post_whose_origin_is_hidden_from_the_relays_own_page_is_taken(self):
        status, _, _ = self.jar.passkey_post("/passkeys/begin", headers={"Origin": "null"})
        self.assertEqual(status, 200)

    def test_a_post_over_the_passkey_cap_is_refused(self):
        status, text, _ = self.jar.post("/login/passkey/finish", raw="x" * (relay.PASSKEY_MAX_BODY + 1),
                                        headers=dict(SAME_PAGE, **{"Content-Type": "application/json"}))
        self.assertEqual((status, json.loads(text)), (413, {"error": relay.PASSKEY_TOO_BIG}))

    def test_the_passkey_cap_is_smaller_than_the_relays_own(self):
        self.assertLess(relay.PASSKEY_MAX_BODY, relay.MAX_BODY)

    def test_a_refused_post_signs_nobody_in_and_asks_no_challenge(self):
        Jar(self.port).passkey_post("/login/passkey/begin", headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(relay.passkey_challenges.waiting, {})


class PasskeyHeaders(PasskeyCase):
    """The script is the relay's own, and the pages that load it allow no other."""

    def test_the_script_is_served_as_javascript(self):
        status, _, r = Jar(self.port).get("/passkey.js")
        self.assertEqual((status, r.getheader("Content-Type")), (200, "text/javascript; charset=utf-8"))

    def test_the_script_is_kept_by_the_browser_for_five_minutes(self):
        self.assertEqual(Jar(self.port).get("/passkey.js")[2].getheader("Cache-Control"), "max-age=300")

    def test_the_script_keeps_the_relays_usual_headers(self):
        r = Jar(self.port).get("/passkey.js")[2]
        self.assertEqual(r.getheader("X-Content-Type-Options"), "nosniff")
        self.assertIn("frame-ancestors 'none'", r.getheader("Content-Security-Policy"))

    def test_the_script_uses_no_eval_and_writes_no_html(self):
        script = Jar(self.port).get("/passkey.js")[1]
        for word in ("eval(", "new Function", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
                     "setTimeout(\"", "http://", "https://"):
            self.assertNotIn(word, script)

    def test_the_sign_in_page_allows_only_the_relays_own_scripts(self):
        csp = Jar(self.port).get("/login")[2].getheader("Content-Security-Policy")
        self.assertEqual(csp, relay.PASSKEY_PAGE_CSP)
        self.assertIn("script-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)

    def test_the_policy_allows_scripts_from_the_relay_only_and_no_frames(self):
        csp = Jar(self.port).get("/login")[2].getheader("Content-Security-Policy")
        rules = dict((part.strip().split(" ", 1) + [""])[:2] for part in csp.split(";"))
        self.assertEqual((rules["default-src"], rules["script-src"], rules["frame-ancestors"], rules["base-uri"]),
                         ("'none'", "'self'", "'none'", "'none'"))
        self.assertNotIn("unsafe-eval", csp)

    def test_the_passkeys_page_allows_only_the_relays_own_scripts(self):
        self.assertEqual(self.jar.get("/passkeys")[2].getheader("Content-Security-Policy"), relay.PASSKEY_PAGE_CSP)

    def test_other_pages_keep_their_usual_policy(self):
        self.assertEqual(self.jar.get("/")[2].getheader("Content-Security-Policy"), "frame-ancestors 'none'")

    def test_the_sign_in_page_loads_the_script_from_the_relay_and_has_no_inline_script(self):
        text = Jar(self.port).get("/login")[1]
        self.assertIn('<script src="/passkey.js" defer></script>', text)
        self.assertEqual(re.findall(r"<script\b(?![^>]*\bsrc=\"/passkey\.js\")", text), [])
        self.assertNotRegex(text, r"\son[a-z]+=")

    def test_the_passkeys_page_has_no_inline_script(self):
        text = self.jar.get("/passkeys")[1]
        self.assertEqual(re.findall(r"<script\b(?![^>]*\bsrc=\"/passkey\.js\")", text), [])
        self.assertNotRegex(text, r"\son[a-z]+=")

    def test_the_sign_in_button_is_drawn_hidden_for_the_script_to_show(self):
        text = Jar(self.port).get("/login")[1]
        self.assertRegex(text, r'<div[^>]*data-passkey[^>]*hidden')
        self.assertIn('id="passkeySignIn"', text)

    def test_the_add_button_is_drawn_hidden_for_the_script_to_show(self):
        self.assertRegex(self.jar.get("/passkeys")[1], r'<div data-passkey hidden>')

    def test_the_create_account_page_has_no_passkey_button(self):
        self.assertNotIn('id="passkeySignIn"', Jar(self.port).get("/signup")[1])

    def script_part(self, name):
        """The text of one function in /passkey.js, from its name to the next function at its level."""
        script = relay.PASSKEY_SCRIPT
        start = script.index("  function %s(" % name)
        end = script.find("\n  function ", start + 1)
        return script[start:end if end > 0 else len(script)]

    def test_adding_words_a_cancelled_passkey_for_adding(self):
        self.assertIn("No passkey was made: it was cancelled or took too long, or this device may already have one "
                      "for this account. Press Add a passkey to try again.", self.script_part("whyNot"))
        self.assertIn("throw problem(whyNot(err, true));", self.script_part("addPasskey"))
        self.assertIn("throw problem(whyNot(null, true));", self.script_part("addPasskey"))

    def test_adding_never_says_to_use_the_password_instead(self):
        part = self.script_part("addPasskey")
        self.assertNotIn("whyNot(err)", part)
        self.assertNotIn("whyNot(null)", part)

    def test_signing_in_words_a_cancelled_passkey_for_signing_in(self):
        self.assertIn("No passkey was used: it was cancelled, it took too long, or this device has no passkey for "
                      "this relay. You can try again, or use your password.", self.script_part("whyNot"))
        self.assertIn("throw problem(whyNot(err)); });", self.script_part("signIn"))

    def test_the_relays_style_sheet_keeps_hidden_things_hidden(self):
        self.assertIn("[hidden]{display:none!important}", relay.RELAY_CSS)

    def test_an_invites_sign_in_points_to_the_sign_in_page_for_a_passkey(self):
        owner = self.signed_in("owner@example.com")
        pid, _ = self.paired_pi(owner)
        text = owner.post("/pis/%s/invite" % pid)[1]
        secret = re.search(r"/invite/([A-Za-z0-9_-]{43,64})</pre>", text).group(1)
        page = Jar(self.port).get("/invite/" + secret)[1]
        self.assertIn('Have a passkey? <a href="/login">Sign in with it</a>', page)


class NoPublicAddress(RelayCase):
    """With no https address configured, passkeys can't be used, and the pages say so plainly."""

    def setUp(self):
        """Take any configured address away for this test."""
        super().setUp()
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop("QUIETNET_RELAY_URL", None)
        os.environ.pop("RAILWAY_PUBLIC_DOMAIN", None)
        self.make_account(EMAIL)
        self.jar = Jar(self.port)
        self.jar.post("/login", form={"email": EMAIL, "password": PASSWORD})

    def test_the_sign_in_page_has_no_passkey_button_and_no_script(self):
        text = Jar(self.port).get("/login")[1]
        self.assertNotIn("passkeySignIn", text)
        self.assertNotIn("<script", text)

    def test_the_passkeys_page_says_why_they_cannot_be_added(self):
        text = self.jar.get("/passkeys")[1]
        self.assertIn(html_text(relay.PASSKEYS_OFF), text)
        self.assertNotIn("passkeyAdd", text)
        self.assertNotIn("<script", text)

    def test_adding_is_refused_with_the_same_sentence(self):
        status, answer, _ = self.jar.passkey_post("/passkeys/begin")
        self.assertEqual((status, answer), (404, {"error": relay.PASSKEYS_OFF}))

    def test_signing_in_is_refused_with_the_same_sentence(self):
        status, answer, _ = Jar(self.port).passkey_post("/login/passkey/begin")
        self.assertEqual((status, answer), (404, {"error": relay.PASSKEYS_OFF}))

    def test_an_http_address_is_not_enough(self):
        os.environ["QUIETNET_RELAY_URL"] = "http://relay.example.com"
        self.assertEqual(self.jar.passkey_post("/passkeys/begin")[0], 404)

    def test_the_host_a_request_names_is_never_used_instead(self):
        status, _, _ = self.jar.passkey_post("/passkeys/begin", headers={"Host": "relay.example.com"})
        self.assertEqual(status, 404)

    def test_an_invites_sign_in_says_nothing_of_passkeys(self):
        owner = self.signed_in("owner@example.com")
        pid, _ = self.paired_pi(owner)
        text = owner.post("/pis/%s/invite" % pid)[1]
        secret = re.search(r"/invite/([A-Za-z0-9_-]{43,64})</pre>", text).group(1)
        page = Jar(self.port).get("/invite/" + secret)[1]
        self.assertIn('name="password"', page)
        self.assertNotIn("Have a passkey?", page)
        self.assertNotIn('href="/login"', page)


# ------------------------------------------------------------------ found in the attack review

P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b


def lift(x):
    """A point of P-256 with the number x, as (x, y), or None if the curve has none there. (P is 3 more
    than a multiple of 4, so a square root is one power.)"""
    rhs = (x * x * x + A * x + P256_B) % P
    y = pow(rhs, (P + 1) // 4, P)
    return (x, y) if y * y % P == rhs else None


def negative(point):
    """The opposite of a point of P-256: the same x, and y on the other side."""
    return point[0], (P - point[1]) % P


def b64_decode(text):
    """Base64url with no padding, as bytes (tests only)."""
    return relay.from_b64url(text, 1 << 16)


class ManyAddresses(PasskeyCase):
    """Passkey sign-ins begun from many network addresses (easy with a block of IPv6 addresses) can't make
    the relay forget a password limit, and are capped for everyone together."""

    def begin_from(self, n, jar=None):
        """Press Sign in with a passkey from the n-th IPv6 block. Returns (status, answer)."""
        status, answer, _ = (jar or Jar(self.port)).passkey_post(
            "/login/passkey/begin", headers={"X-Forwarded-For": "2001:db8:%x:%x::1" % (n >> 16, n & 0xffff)})
        return status, answer

    def test_sign_ins_begun_from_many_addresses_never_free_a_locked_password(self):
        relay.throttle.MAX_NAMES = 20                   # the relay's own, made small so a flood is quick to try
        self.addCleanup(delattr, relay.throttle, "MAX_NAMES")
        guesser = Jar(self.port)
        for _ in range(relay.LOGIN_LIMIT_PER_EMAIL[0]):
            self.assertEqual(guesser.post("/login", form={"email": EMAIL, "password": "wrong password"})[0], 200)
        for n in range(60):
            self.assertEqual(self.begin_from(n)[0], 200)
        self.assertEqual(guesser.post("/login", form={"email": EMAIL, "password": "wrong password"})[0], 429)

    def test_passkey_sign_ins_begun_from_everyone_together_are_capped(self):
        self.limit("PASSKEY_TRIES_OVERALL", (3, 900))
        for n in range(3):
            self.assertEqual(self.begin_from(n)[0], 200)
        self.assertEqual(self.begin_from(3), (429, {"error": relay.TOO_MANY}))

    def test_beginning_a_sign_in_is_counted_overall(self):
        self.begin_from(0)
        self.assertEqual(len(relay.throttle.failures["passkey-tries"]), 1)

    def test_a_browser_that_signed_in_here_before_passes_the_overall_cap_on_sign_ins_begun(self):
        self.limit("PASSKEY_TRIES_OVERALL", (3, 900))
        for _ in range(3):
            relay.throttle.fail("passkey-tries")
        self.assertEqual(self.begin_from(7, jar=self.jar)[0], 200)

    def test_a_made_up_signed_in_before_marker_does_not_pass_the_overall_cap_on_sign_ins_begun(self):
        self.limit("PASSKEY_TRIES_OVERALL", (3, 900))
        for _ in range(3):
            relay.throttle.fail("passkey-tries")
        jar = Jar(self.port)
        jar.cookies["qn_known"] = "%d.%s" % (self.uid, "0" * 32)
        self.assertEqual(self.begin_from(7, jar=jar), (429, {"error": relay.TOO_MANY}))


class RemovingIsNeverADeadEnd(PasskeyCase):
    """Without a recent sign-in, Remove asks for the password and gives a box for it, whatever the add
    section says, and the remove then goes ahead."""

    def remove(self, jar=None):
        """Press Remove and Yes for the account's first passkey. Returns (status, page)."""
        status, text, _ = (jar or self.jar).post("/passkeys/remove", form={"passkey": self.number(), "sure": "yes"})
        return status, text

    def at_the_cap(self):
        """Give the account the most passkeys it may have, then make its sign-in no longer recent."""
        device = Device(seed=b"many")
        for _ in range(relay.MAX_PASSKEYS_PER_ACCOUNT):
            self.added(device=device)
        self.not_recent()

    def passkeys_off(self):
        """Give the account one passkey, then take the relay's public address away, as when it changes."""
        self.added()
        os.environ.pop("QUIETNET_RELAY_URL", None)
        os.environ.pop("RAILWAY_PUBLIC_DOMAIN", None)
        self.not_recent()

    def asks_with_a_box(self, status, text):
        """Check a refused remove asked for the password and gave a box for it."""
        self.assertEqual(status, 403)
        self.assertIn(html_text(relay.NEEDS_RECENT_REMOVE), text)
        self.assertIn('action="/passkeys/confirm"', text)
        self.assertIn('name="password"', text)

    def confirmed(self):
        """Give the password in the box, as the page asks."""
        status, _, r = self.jar.post("/passkeys/confirm", form={"password": PASSWORD})
        self.assertEqual((status, r.getheader("Location")), (303, "/passkeys"))

    def test_removing_at_the_cap_without_a_recent_sign_in_gives_a_box_for_the_password(self):
        self.at_the_cap()
        self.asks_with_a_box(*self.remove())

    def test_removing_at_the_cap_goes_ahead_once_the_password_is_given(self):
        self.at_the_cap()
        self.remove()
        self.confirmed()
        self.assertEqual(self.remove()[0], 303)
        self.assertEqual(len(self.stored()), relay.MAX_PASSKEYS_PER_ACCOUNT - 1)

    def test_a_wrong_password_given_to_remove_at_the_cap_gives_the_box_again(self):
        self.at_the_cap()
        self.remove()
        status, text, _ = self.jar.post("/passkeys/confirm", form={"password": "wrong password"})
        self.assertEqual(status, 200)
        self.assertIn("Wrong password.", text)
        self.assertIn('action="/passkeys/confirm"', text)

    def test_removing_with_passkeys_off_without_a_recent_sign_in_gives_a_box_for_the_password(self):
        self.passkeys_off()
        self.asks_with_a_box(*self.remove())

    def test_removing_with_passkeys_off_goes_ahead_once_the_password_is_given(self):
        self.passkeys_off()
        self.remove()
        self.confirmed()
        self.assertEqual(self.remove()[0], 303)
        self.assertEqual(self.stored(), [])

    def test_removing_at_another_address_of_the_relay_gives_a_box_for_the_password(self):
        self.added()
        self.not_recent()
        self.jar.host = "quietnet.up.railway.app"
        self.asks_with_a_box(*self.remove())

    def test_the_box_is_given_once_only(self):
        self.added()
        self.not_recent()
        self.assertEqual(self.remove()[1].count('action="/passkeys/confirm"'), 1)


class PasskeyNumbers(PasskeyCase):
    """A passkey's number from a form is looked up only when it could be one."""

    def setUp(self):
        """Add one passkey from the device."""
        super().setUp()
        self.added(name="Kitchen tablet")

    def test_renaming_a_number_too_large_for_the_database_is_answered_as_no_such_passkey(self):
        status, text, _ = self.jar.post("/passkeys/rename", form={"passkey": str(2 ** 63), "name": "x"})
        self.assertEqual(status, 404)
        self.assertIn(html_text(relay.NO_SUCH_PASSKEY), text)

    def test_removing_a_number_too_large_for_the_database_is_answered_as_no_such_passkey(self):
        status, text, _ = self.jar.post("/passkeys/remove", form={"passkey": str(2 ** 63), "sure": "yes"})
        self.assertEqual(status, 404)
        self.assertIn(html_text(relay.NO_SUCH_PASSKEY), text)
        self.assertEqual(len(self.stored()), 1)

    def test_a_passkey_numbered_the_largest_the_database_holds_is_found_and_renamed(self):
        largest = 2 ** 63 - 1
        relay.sql("UPDATE passkeys SET id=? WHERE id=?", (largest, self.number()), commit=True)
        status, _, r = self.jar.post("/passkeys/rename", form={"passkey": str(largest), "name": "Hall phone"})
        self.assertEqual((status, r.getheader("Location")), (303, "/passkeys?done=renamed"))
        self.assertEqual([row[:2] for row in self.stored()], [(largest, "Hall phone")])

    def test_a_number_written_with_anything_but_digits_is_answered_as_no_such_passkey(self):
        for text in (" %d" % self.number(), "+%d" % self.number(), "%d.0" % self.number(), "0", "-1", ""):
            status, _, _ = self.jar.post("/passkeys/rename", form={"passkey": text, "name": "x"})
            self.assertEqual(status, 404, text)
        self.assertEqual(self.stored()[0][1], "Kitchen tablet")


class AnotherAddress(PasskeyCase):
    """A relay reached at another of its names (its Railway name beside a domain of its own) offers no
    passkey there, where one could only fail, and points to its own address instead."""

    OTHER = "quietnet.up.railway.app"

    def test_the_sign_in_page_at_another_address_has_no_passkey_button_and_no_script(self):
        text = Jar(self.port, host=self.OTHER).get("/login")[1]
        self.assertNotIn("passkeySignIn", text)
        self.assertNotIn("<script", text)

    def test_the_sign_in_page_at_another_address_links_to_the_relays_own_address(self):
        text = Jar(self.port, host=self.OTHER).get("/login")[1]
        self.assertIn('Have a passkey? It works only at this relay&#x27;s own address: <a href="%s/login">%s</a>.'
                      % (ORIGIN, RP_ID), text)

    def test_the_link_is_made_from_the_configured_address_never_the_requests(self):
        text = Jar(self.port, host="evil.example").get("/login")[1]
        self.assertIn('href="%s/login"' % ORIGIN, text)
        self.assertNotIn("evil.example", text)

    def test_the_sign_in_page_at_the_relays_own_address_in_capitals_with_port_443_offers_a_passkey(self):
        text = Jar(self.port, host="Relay.EXAMPLE.com:443").get("/login")[1]
        self.assertIn('id="passkeySignIn"', text)
        self.assertIn(relay.PASSKEY_SCRIPT_TAG, text)

    def test_the_sign_in_page_at_another_port_offers_no_passkey(self):
        text = Jar(self.port, host=RP_ID + ":8443").get("/login")[1]
        self.assertNotIn("passkeySignIn", text)

    def test_the_passkeys_page_at_another_address_offers_no_adding_and_links_to_the_relays_own_address(self):
        self.jar.host = self.OTHER
        text = self.jar.get("/passkeys")[1]
        self.assertNotIn("passkeyAdd", text)
        self.assertNotIn("<script", text)
        self.assertIn('Passkeys can be added only at this relay&#x27;s own address: <a href="%s/passkeys">%s</a>.'
                      % (ORIGIN, RP_ID), text)

    def test_a_port_in_the_configured_address_must_be_in_the_requests_too(self):
        os.environ["QUIETNET_RELAY_URL"] = ORIGIN + ":8443"
        self.assertNotIn("passkeySignIn", Jar(self.port).get("/login")[1])
        self.assertIn("passkeySignIn", Jar(self.port, host=RP_ID + ":8443").get("/login")[1])


class BackedUp(PasskeyCase):
    """The backup flags: BS (backed up) is never taken without BE (may be backed up), as WebAuthn says."""

    def test_a_new_passkey_said_to_be_backed_up_but_not_allowed_to_be_is_refused(self):
        self.refused_adding(flags=UP_UV | 0x40 | 0x10)

    def test_a_new_passkey_that_may_be_and_is_backed_up_is_added(self):
        self.added(flags=UP_UV | 0x40 | 0x08 | 0x10)

    def test_a_sign_in_said_to_be_backed_up_but_not_allowed_to_be_is_refused(self):
        self.added()
        self.refused_sign_in(flags=UP_UV | 0x10)

    def test_a_sign_in_from_a_passkey_that_may_be_and_is_backed_up_is_accepted(self):
        self.added()
        self.assertEqual(self.sign_in(flags=UP_UV | 0x08 | 0x10)[0], 200)

    def test_authenticator_data_said_to_be_backed_up_but_not_allowed_to_be_is_refused(self):
        with self.assertRaises(relay.PasskeyProblem):
            relay.parse_auth_data(hashlib.sha256(RP_ID.encode()).digest() + bytes([UP_UV | 0x10]) + bytes(4))


class SignInAnswersPlainly(PasskeyCase):
    """A sign-in whose answer reaches an awkward corner of the checks gets the usual 400, never an error."""

    def setUp(self):
        """Add one passkey from the device."""
        super().setUp()
        self.added()

    def answer_with(self, change):
        """Sign in with the device's answer changed by `change` (a function of the answer); returns
        (status, reply)."""
        jar = Jar(self.port)
        answer = self.device.get(self.begin_signing_in(jar))
        change(answer)
        status, reply, _ = jar.passkey_post("/login/passkey/finish", answer)
        return status, reply

    def test_a_signature_whose_check_sums_to_infinity_is_refused_plainly(self):
        def at_infinity(answer):
            """Make r the one number for which the check's sum is the point at infinity."""
            response = answer["response"]
            signed = b64_decode(response["authenticatorData"]) + hashlib.sha256(
                b64_decode(response["clientDataJSON"])).digest()
            e = int.from_bytes(hashlib.sha256(signed).digest(), "big")
            d = list(self.device.passkeys.values())[-1]["key"]
            response["signature"] = b64(der_pair(-e * pow(d, N - 2, N) % N, 1))
        self.assertEqual(self.answer_with(at_infinity), (400, {"error": relay.PASSKEY_SIGN_IN_FAILED}))
        self.assertTrue(any("with a signature that is not good" in line for line in self.said), self.said)

    def test_authenticator_data_shorter_than_37_bytes_is_refused_plainly(self):
        def cut_short(answer):
            """Send 20 bytes of authenticator data."""
            answer["response"]["authenticatorData"] = b64(bytes(20))
        self.assertEqual(self.answer_with(cut_short), (400, {"error": relay.PASSKEY_SIGN_IN_FAILED}))
        self.assertTrue(any("authenticator data of the wrong length" in line for line in self.said), self.said)

    def test_an_unforeseen_error_in_the_checks_is_refused_plainly_and_counted(self):
        with mock.patch.object(relay.Relay, "check_passkey_sign_in", side_effect=OverflowError("secret 123")):
            self.assertEqual(self.answer_with(lambda answer: None), (400, {"error": relay.PASSKEY_SIGN_IN_FAILED}))
        self.assertEqual(len(relay.throttle.failures["passkey"]), 1)
        self.assertIn("Passkeys: a sign-in with a passkey was refused: an unforeseen error (OverflowError) while "
                      "checking it.", self.said)

    def test_an_unforeseen_error_while_adding_is_refused_plainly(self):
        with mock.patch.object(relay.Relay, "check_new_passkey", side_effect=IndexError("secret 123")):
            status, answer = self.add()
        self.assertEqual((status, answer), (400, {"error": relay.PASSKEY_NOT_ADDED}))
        self.assertFalse(any("secret 123" in line for line in self.said))


class CornersOfTheChecks(unittest.TestCase):
    """Checks that each guard one rare case: each test fails with its check taken out."""

    def test_a_signature_whose_check_sums_to_infinity_is_not_good(self):
        d, message = P256_FIRST_D, b"QuietNet at infinity"
        e = int.from_bytes(hashlib.sha256(message).digest(), "big")
        r = -e * pow(d, N - 2, N) % N
        self.assertFalse(relay.ecdsa_p256_verify(times(d, G), message, der_pair(r, 1)))

    def test_authenticator_data_with_nothing_in_it_is_refused(self):
        with self.assertRaises(relay.PasskeyProblem):
            relay.parse_auth_data(b"")

    def test_authenticator_data_of_36_bytes_is_refused(self):
        with self.assertRaises(relay.PasskeyProblem):
            relay.parse_auth_data(hashlib.sha256(RP_ID.encode()).digest() + bytes([UP_UV]) + bytes(3))

    def with_extensions(self, size):
        """Authenticator data of exactly `size` bytes: a well-formed map of extensions fills it out."""
        filler = size - 37 - 6          # the map's own bytes: its head, the key "x" and a two-byte length
        return (hashlib.sha256(RP_ID.encode()).digest() + bytes([UP_UV | 0x80]) + bytes(4)
                + cbor({"x": bytes(filler)}))

    def test_authenticator_data_of_the_most_bytes_allowed_is_read(self):
        data = self.with_extensions(relay.AUTH_DATA_MOST)
        self.assertEqual(len(data), relay.AUTH_DATA_MOST)
        self.assertEqual(relay.parse_auth_data(data)["flags"], UP_UV | 0x80)

    def test_authenticator_data_one_byte_over_the_most_allowed_is_refused(self):
        data = self.with_extensions(relay.AUTH_DATA_MOST + 1)
        self.assertEqual(len(data), relay.AUTH_DATA_MOST + 1)
        with self.assertRaises(relay.PasskeyProblem):
            relay.parse_auth_data(data)

    def test_cross_origin_anything_but_false_is_refused(self):
        challenge = os.urandom(32)
        for value in ("true", 1, None, "false", [], 0, True):
            raw = json.dumps({"type": "webauthn.get", "challenge": relay.b64url(challenge), "origin": ORIGIN,
                              "crossOrigin": value}).encode()
            with self.assertRaises(relay.PasskeyProblem, msg=repr(value)):
                relay.check_client_data(raw, "webauthn.get", challenge, ORIGIN)

    def test_cross_origin_false_is_taken(self):
        challenge = os.urandom(32)
        raw = json.dumps({"type": "webauthn.get", "challenge": relay.b64url(challenge), "origin": ORIGIN,
                          "crossOrigin": False}).encode()
        self.assertIsNone(relay.check_client_data(raw, "webauthn.get", challenge, ORIGIN))

    def es256_key(self, x, y):
        """An ES256 COSE key whose x and y are the bytes given, of whatever length."""
        return {1: 2, 3: -7, -1: 1, -2: x, -3: y}

    def test_an_es256_key_whose_x_is_31_or_33_bytes_is_refused(self):
        x, y = lift(5)                  # a point whose x fits in one byte, so it can be written short or long
        self.assertEqual(relay.cose_key(self.es256_key(x.to_bytes(32, "big"), y.to_bytes(32, "big")))[1], (x, y))
        for size in (31, 33):
            with self.assertRaises(relay.PasskeyProblem, msg=size):
                relay.cose_key(self.es256_key(x.to_bytes(size, "big"), y.to_bytes(32, "big")))

    def test_an_es256_key_whose_y_is_31_or_33_bytes_is_refused(self):
        x = 1
        while not (lift(x) and min(lift(x)[1], P - lift(x)[1]) < 1 << 248):   # a point whose y fits in 31 bytes
            x += 1
        point = lift(x) if lift(x)[1] < 1 << 248 else negative(lift(x))
        self.assertEqual(relay.cose_key(self.es256_key(x.to_bytes(32, "big"), point[1].to_bytes(32, "big")))[1], point)
        for size in (31, 33):
            with self.assertRaises(relay.PasskeyProblem, msg=size):
                relay.cose_key(self.es256_key(x.to_bytes(32, "big"), point[1].to_bytes(size, "big")))

    def test_an_rs256_algorithm_with_the_key_type_of_an_es256_key_is_refused(self):
        with self.assertRaises(relay.PasskeyProblem):
            relay.cose_key({1: 2, 3: -257, -1: FIRST_RSA[0].to_bytes(256, "big"), -2: b"\x01\x00\x01"})

    def test_a_good_signature_whose_point_has_x_at_or_above_n_is_accepted(self):
        x = N
        while not lift(x):
            x += 1
        big = lift(x)                   # a point R of the curve with x from N up, so r = x - N
        r, s = x - N, 0x1234567
        message = b"QuietNet with r taken modulo n"
        e = int.from_bytes(hashlib.sha256(message).digest(), "big")
        w = pow(s, N - 2, N)
        u1, u2 = e * w % N, r * w % N
        key = times(pow(u2, N - 2, N), point_sum(big, negative(times(u1, G))))     # Q = (R - u1 G) / u2
        self.assertTrue(relay.ecdsa_p256_verify(key, message, der_pair(r, s)))

    def test_a_good_signature_by_the_key_n_minus_1_is_accepted(self):
        message = b"QuietNet signed by the key that is minus G"
        self.assertEqual(times(N - 1, G), negative(G))
        self.assertTrue(relay.ecdsa_p256_verify(negative(G), message, es256_sign(N - 1, message)))

    def test_an_rsa_signature_one_byte_short_is_refused(self):
        message = b"QuietNet short signature 12"        # its signature by the first RSA key starts with a 0 byte
        signature = rs256_sign(FIRST_RSA[0], RSA_FIRST_D, message)
        self.assertEqual(signature[0], 0)
        self.assertTrue(relay.rsa_sha256_verify(FIRST_RSA, message, signature))
        self.assertFalse(relay.rsa_sha256_verify(FIRST_RSA, message, signature[1:]))


class WhichAddressPasskeysUse(unittest.TestCase):
    """passkey_site() when QUIETNET_RELAY_URL and Railway's name disagree."""

    def test_an_http_relay_url_for_this_computer_turns_passkeys_off_even_with_railways_name(self):
        self.assertIsNone(relay.passkey_site({"QUIETNET_RELAY_URL": "http://localhost:8080",
                                              "RAILWAY_PUBLIC_DOMAIN": "quiet.up.railway.app"}))

    def test_an_http_relay_url_for_another_computer_is_passed_over_for_railways_name(self):
        self.assertEqual(relay.passkey_site({"QUIETNET_RELAY_URL": "http://relay.example.com",
                                             "RAILWAY_PUBLIC_DOMAIN": "quiet.up.railway.app"}),
                         ("https://quiet.up.railway.app", "quiet.up.railway.app"))

    def test_an_https_relay_url_wins_over_railways_name(self):
        self.assertEqual(relay.passkey_site({"QUIETNET_RELAY_URL": ORIGIN,
                                             "RAILWAY_PUBLIC_DOMAIN": "quiet.up.railway.app"}), (ORIGIN, RP_ID))


class TheLooks(unittest.TestCase):
    """The relay's three looks stay complete with the passkey styles added (each look setting every
    name Calm sets is checked in test_relay.py)."""

    def test_the_passkey_styles_use_only_colour_and_size_names_the_looks_set(self):
        css = relay.RELAY_CSS
        start, end = css.index(".passkeys h2"), css.index(".renameform input[type=text]")
        used = set(re.findall(r"var\((--[a-z0-9-]+)", css[start:end + 200]))
        self.assertTrue(used)
        for name in used:
            self.assertIn(name + ":", css, name)

    def test_the_passkey_styles_name_no_fixed_colour(self):
        css = relay.RELAY_CSS
        start, end = css.index(".passkeys h2"), css.index(".renameform input[type=text]")
        self.assertNotRegex(css[start:end + 60], r"#[0-9a-fA-F]{3,6}\b|rgb")


if __name__ == "__main__":
    unittest.main()
