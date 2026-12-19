import hashlib

ALG = "sha256"


def matched(value):
    match value:
        case Box(v=ALG):
            hashlib.new(ALG)


def nested(value):
    match value:
        case Box(v=[1, ALG]) | Box(v=(2 as ALG)):
            hashlib.new(ALG)


def constant(value):
    match value:
        case Box(v=names.ALG, ALG=1):
            hashlib.new(ALG)


class Settings:
    global NAME
    NAME = "sha512"

    def module(self):
        return hashlib.new(NAME)


class Local:
    global OTHER
    OTHER = "md5"

    def own(self):
        OTHER = "sha384"
        return hashlib.new(OTHER)

    def outer(self):
        OTHER = "sha1"

        def inside():
            return hashlib.new(OTHER)

        return inside


class Body:
    ONE = "sha224"
    first = [x for x in hashlib.new(ONE).digest()]
    second = [x for y in (1,) for x in hashlib.new(ONE).digest()]
    element = [hashlib.new(ONE) for x in (1,)]


def shadowed(items):
    SAME = "sha3_256"
    return [SAME for SAME in hashlib.new(SAME).digest()]
