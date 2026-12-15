"""Bounded parsers and codecs for non-executable binary-domain representations."""
from __future__ import annotations
from dataclasses import dataclass
import struct
from typing import Dict, Optional, Tuple


class DomainFormatError(ValueError):
    """Malformed or inconsistent domain data."""


@dataclass(frozen=True)
class AddressImage:
    format: str
    data: Dict[int, int]
    start_address: Optional[int]
    record_count: int

    @property
    def byte_count(self) -> int:
        return len(self.data)

    @property
    def address_range(self) -> Optional[Tuple[int, int]]:
        return (min(self.data), max(self.data) + 1) if self.data else None


@dataclass(frozen=True)
class UF2Image:
    family_id: Optional[int]
    blocks: int
    data: Dict[int, int]

    @property
    def byte_count(self) -> int:
        return len(self.data)


@dataclass(frozen=True)
class DTBHeader:
    total_size: int
    structure_offset: int
    strings_offset: int
    reserve_offset: int
    version: int
    last_compatible_version: int
    boot_cpuid: int
    structure_size: int
    strings_size: int


class BinaryDomainEngine:
    BCD_8421 = {d: f"{d:04b}" for d in range(10)}
    AIKEN_2421 = {0:"0000",1:"0001",2:"0010",3:"0011",4:"0100",5:"1011",6:"1100",7:"1101",8:"1110",9:"1111"}
    WEIGHTED_5421 = {0:"0000",1:"0001",2:"0010",3:"0011",4:"0100",5:"1000",6:"1001",7:"1010",8:"1100",9:"1101"}

    @staticmethod
    def _digits(value: int):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise DomainFormatError("decimal value must be a non-negative integer")
        return [int(c) for c in str(value)]

    @staticmethod
    def _nibbles(bits: str):
        if not isinstance(bits, str) or len(bits) % 4 or any(c not in "01" for c in bits):
            raise DomainFormatError("expected a bit string whose length is a multiple of four")

    @classmethod
    def encode_bcd(cls, value: int) -> str:
        return "".join(cls.BCD_8421[d] for d in cls._digits(value))

    @classmethod
    def decode_bcd(cls, bits: str) -> int:
        cls._nibbles(bits)
        digits = [int(bits[i:i+4], 2) for i in range(0, len(bits), 4)]
        if any(d > 9 for d in digits):
            raise DomainFormatError("invalid 8421 BCD digit")
        return int("".join(map(str, digits)) or "0")

    @classmethod
    def encode_weighted(cls, value: int, scheme: str = "2421") -> str:
        table = cls.AIKEN_2421 if scheme == "2421" else cls.WEIGHTED_5421 if scheme == "5421" else None
        if table is None:
            raise DomainFormatError("supported weighted schemes are 2421 and 5421")
        return "".join(table[d] for d in cls._digits(value))

    @classmethod
    def decode_weighted(cls, bits: str, scheme: str = "2421") -> int:
        table = cls.AIKEN_2421 if scheme == "2421" else cls.WEIGHTED_5421 if scheme == "5421" else None
        if table is None:
            raise DomainFormatError("supported weighted schemes are 2421 and 5421")
        cls._nibbles(bits)
        reverse = {v:k for k,v in table.items()}
        try:
            return int("".join(str(reverse[bits[i:i+4]]) for i in range(0,len(bits),4)) or "0")
        except KeyError as exc:
            raise DomainFormatError(f"invalid {scheme} weighted digit") from exc

    @classmethod
    def encode_excess3(cls, value: int) -> str:
        return "".join(f"{d+3:04b}" for d in cls._digits(value))

    @classmethod
    def decode_excess3(cls, bits: str) -> int:
        cls._nibbles(bits)
        digits = [int(bits[i:i+4],2)-3 for i in range(0,len(bits),4)]
        if any(not 0 <= d <= 9 for d in digits):
            raise DomainFormatError("invalid Excess-3 digit")
        return int("".join(map(str,digits)) or "0")

    @staticmethod
    def gray_encode(value: int) -> int:
        if isinstance(value,bool) or not isinstance(value,int) or value < 0:
            raise DomainFormatError("Gray input must be a non-negative integer")
        return value ^ (value >> 1)

    @staticmethod
    def gray_decode(gray: int) -> int:
        if isinstance(gray,bool) or not isinstance(gray,int) or gray < 0:
            raise DomainFormatError("Gray input must be a non-negative integer")
        value, shift = gray, gray >> 1
        while shift:
            value ^= shift
            shift >>= 1
        return value

    @staticmethod
    def decode_text(data: bytes, encoding: str = "utf-8", errors: str = "strict") -> str:
        aliases = {"ascii":"ascii","ebcdic":"cp037","utf8":"utf-8","utf16le":"utf-16le","utf16be":"utf-16be"}
        try:
            return data.decode(aliases.get(encoding.lower(), encoding), errors=errors)
        except (LookupError, UnicodeError) as exc:
            raise DomainFormatError(f"text decoding failed for {encoding}: {exc}") from exc

    @staticmethod
    def encode_even_parity(byte: int) -> int:
        if not 0 <= byte <= 255:
            raise DomainFormatError("byte must be in range 0..255")
        return ((byte.bit_count() & 1) << 8) | byte

    @staticmethod
    def check_even_parity(word: int, width: int = 9) -> bool:
        if width < 2 or word < 0 or word >= (1 << width):
            raise DomainFormatError("parity word outside declared width")
        return word.bit_count() % 2 == 0

    @staticmethod
    def hamming74_encode(nibble: int) -> int:
        if not 0 <= nibble <= 15:
            raise DomainFormatError("Hamming(7,4) input must be 0..15")
        d1,d2,d3,d4 = (nibble>>3)&1,(nibble>>2)&1,(nibble>>1)&1,nibble&1
        p1,p2,p4 = d1^d2^d4,d1^d3^d4,d2^d3^d4
        bits = [0,p1,p2,d1,p4,d2,d3,d4]
        return sum(bits[i] << (7-i) for i in range(1,8))

    @staticmethod
    def hamming74_decode(codeword: int) -> Tuple[int, int]:
        if not 0 <= codeword < 128:
            raise DomainFormatError("Hamming(7,4) codeword must be 0..127")
        b = [0] + [(codeword >> (7-i)) & 1 for i in range(1,8)]
        s1,s2,s4 = b[1]^b[3]^b[5]^b[7],b[2]^b[3]^b[6]^b[7],b[4]^b[5]^b[6]^b[7]
        syndrome = s1 | (s2 << 1) | (s4 << 2)
        corrected = codeword ^ (1 << (7-syndrome)) if syndrome else codeword
        cb = [0] + [(corrected >> (7-i)) & 1 for i in range(1,8)]
        return (cb[3]<<3)|(cb[5]<<2)|(cb[6]<<1)|cb[7], syndrome

    @staticmethod
    def relation_properties(universe, relation_pairs):
        elements = list(universe)
        if len(set(elements)) != len(elements):
            raise DomainFormatError("relation universe contains duplicates")
        relation = set()
        for pair in relation_pairs:
            if len(pair) != 2 or pair[0] not in elements or pair[1] not in elements:
                raise DomainFormatError("relation pair must contain two universe elements")
            relation.add((pair[0], pair[1]))
        reflexive = all((x, x) in relation for x in elements)
        irreflexive = all((x, x) not in relation for x in elements)
        symmetric = all((b, a) in relation for a, b in relation)
        antisymmetric = all(a == b or (b, a) not in relation for a, b in relation)
        transitive = all((a, d) in relation for a, b in relation for c, d in relation if b == c)
        total = all((a, b) in relation or (b, a) in relation for a in elements for b in elements if a != b)
        return {
            "reflexive": reflexive, "irreflexive": irreflexive, "symmetric": symmetric,
            "antisymmetric": antisymmetric, "transitive": transitive, "total": total,
            "equivalence_relation": reflexive and symmetric and transitive,
            "partial_order": reflexive and antisymmetric and transitive,
            "pair_count": len(relation),
        }

    @staticmethod
    def analyze_binary_tree(nodes, max_nodes: int = 100000, max_depth: int = 512):
        if len(nodes) > max_nodes:
            raise DomainFormatError("binary tree node budget exceeded")
        if not nodes:
            return {"node_count": 0, "height": 0, "preorder": [], "inorder": [], "postorder": [], "is_bst": True}
        children = []
        indegree = [0] * len(nodes)
        for i, node in enumerate(nodes):
            left, right = node.get("left"), node.get("right")
            for child in (left, right):
                if child is not None:
                    if not isinstance(child, int) or child < 0 or child >= len(nodes) or child == i:
                        raise DomainFormatError("binary tree child index is invalid")
                    indegree[child] += 1
                    if indegree[child] > 1:
                        raise DomainFormatError("binary tree node has multiple parents")
            children.append((left, right))
        roots = [i for i, degree in enumerate(indegree) if degree == 0]
        if len(roots) != 1:
            raise DomainFormatError("binary tree must have exactly one root")
        preorder, inorder, postorder, active, visited = [], [], [], set(), set()
        bst = True
        def visit(index, depth, low, high):
            nonlocal bst
            if index is None:
                return 0
            if depth > max_depth:
                raise DomainFormatError("binary tree depth budget exceeded")
            if index in active:
                raise DomainFormatError("binary tree contains a cycle")
            if index in visited:
                raise DomainFormatError("binary tree node is multiply reachable")
            active.add(index)
            visited.add(index)
            value = nodes[index].get("value")
            if low is not None and not value > low: bst = False
            if high is not None and not value < high: bst = False
            preorder.append(value)
            left, right = children[index]
            lh = visit(left, depth + 1, low, value)
            inorder.append(value)
            rh = visit(right, depth + 1, value, high)
            postorder.append(value)
            active.remove(index)
            return 1 + max(lh, rh)
        height = visit(roots[0], 1, None, None)
        if len(visited) != len(nodes):
            raise DomainFormatError("binary tree contains unreachable nodes")
        return {"node_count": len(nodes), "height": height, "preorder": preorder,
                "inorder": inorder, "postorder": postorder, "is_bst": bst}

    @staticmethod
    def binary_option_payoff(spot: float, strike: float, direction: str,
                             payout: float, premium: float, inclusive: bool = False):
        import math
        values = (spot, strike, payout, premium)
        if any(not isinstance(v, (int, float)) or not math.isfinite(v) for v in values):
            raise DomainFormatError("option inputs must be finite numbers")
        if payout < 0 or premium < 0:
            raise DomainFormatError("payout and premium must be non-negative")
        direction = direction.upper()
        if direction not in {"CALL", "PUT"}:
            raise DomainFormatError("direction must be CALL or PUT")
        in_money = (spot >= strike if inclusive else spot > strike) if direction == "CALL" else (spot <= strike if inclusive else spot < strike)
        gross = float(payout) if in_money else 0.0
        return {"in_the_money": in_money, "gross_payout": gross,
                "net_pnl": gross - float(premium), "direction": direction,
                "settlement": "cash_or_nothing"}

    @staticmethod
    def parse_binary_formula(formula: str):
        import re
        if not isinstance(formula, str) or not formula:
            raise DomainFormatError("formula must be a non-empty string")
        tokens = re.findall(r"([A-Z][a-z]?)([0-9]*)", formula)
        if "".join(element + count for element, count in tokens) != formula:
            raise DomainFormatError("formula contains unsupported syntax")
        composition = {}
        for element, count in tokens:
            composition[element] = composition.get(element, 0) + (int(count) if count else 1)
        if len(composition) != 2:
            raise DomainFormatError("binary material formula must contain exactly two elements")
        return composition

    @staticmethod
    def validate_binary_orbit(period_days: float, eccentricity: float):
        import math
        if not math.isfinite(period_days) or period_days <= 0:
            raise DomainFormatError("orbital period must be finite and positive")
        if not math.isfinite(eccentricity) or not 0 <= eccentricity < 1:
            raise DomainFormatError("bound Keplerian orbit requires eccentricity in [0, 1)")
        return {"period_days": period_days, "eccentricity": eccentricity, "bound_orbit": True}

    @staticmethod
    def parse_intel_hex(text: str, max_address: int = 0xFFFFFFFF) -> AddressImage:
        memory, upper, start, count, eof = {}, 0, None, 0, False
        for lineno, raw in enumerate(text.splitlines(), 1):
            line = raw.strip()
            if not line:
                continue
            if eof:
                raise DomainFormatError(f"record after EOF at line {lineno}")
            if not line.startswith(":") or len(line) < 11:
                raise DomainFormatError(f"invalid Intel HEX record at line {lineno}")
            try:
                rec = bytes.fromhex(line[1:])
            except ValueError as exc:
                raise DomainFormatError(f"invalid hex at line {lineno}") from exc
            n, addr, typ = rec[0], int.from_bytes(rec[1:3],"big"), rec[3]
            if len(rec) != n+5 or sum(rec) & 255:
                raise DomainFormatError(f"length/checksum mismatch at line {lineno}")
            payload = rec[4:4+n]
            count += 1
            if typ == 0:
                base = upper + addr
                if base+n-1 > max_address:
                    raise DomainFormatError("Intel HEX address exceeds limit")
                for j,b in enumerate(payload):
                    a = base+j
                    if a in memory and memory[a] != b:
                        raise DomainFormatError(f"conflicting overlap at 0x{a:x}")
                    memory[a] = b
            elif typ == 1:
                if n or addr:
                    raise DomainFormatError("malformed EOF record")
                eof = True
            elif typ == 2:
                if n != 2 or addr:
                    raise DomainFormatError("malformed segment address record")
                upper = int.from_bytes(payload,"big") << 4
            elif typ == 4:
                if n != 2 or addr:
                    raise DomainFormatError("malformed linear address record")
                upper = int.from_bytes(payload,"big") << 16
            elif typ in (3,5):
                if n != 4 or addr:
                    raise DomainFormatError("malformed start address record")
                start = int.from_bytes(payload,"big") if typ == 5 else (int.from_bytes(payload[:2],"big")<<4)+int.from_bytes(payload[2:],"big")
            else:
                raise DomainFormatError(f"unsupported Intel HEX record type {typ}")
        if not eof:
            raise DomainFormatError("missing Intel HEX EOF record")
        return AddressImage("intel_hex",memory,start,count)

    @staticmethod
    def parse_srec(text: str, max_address: int = 0xFFFFFFFF) -> AddressImage:
        memory, start, count, data_count = {}, None, 0, 0
        widths = {"0":2,"1":2,"2":3,"3":4,"5":2,"6":3,"7":4,"8":3,"9":2}
        for lineno, raw in enumerate(text.splitlines(),1):
            line = raw.strip()
            if not line:
                continue
            if len(line)<4 or line[0]!="S" or line[1] not in widths:
                raise DomainFormatError(f"invalid S-record at line {lineno}")
            try:
                rec = bytes.fromhex(line[2:])
            except ValueError as exc:
                raise DomainFormatError(f"invalid S-record hex at line {lineno}") from exc
            if len(rec)<2 or rec[0]!=len(rec)-1 or (sum(rec)&255)!=255:
                raise DomainFormatError(f"S-record length/checksum mismatch at line {lineno}")
            typ, aw = line[1], widths[line[1]]
            addr, payload = int.from_bytes(rec[1:1+aw],"big"), rec[1+aw:-1]
            count += 1
            if typ in "123":
                if addr+len(payload)-1 > max_address:
                    raise DomainFormatError("S-record address exceeds limit")
                for j,b in enumerate(payload):
                    a=addr+j
                    if a in memory and memory[a]!=b:
                        raise DomainFormatError(f"conflicting overlap at 0x{a:x}")
                    memory[a]=b
                data_count += 1
            elif typ in "789":
                start = addr
            elif typ in "56":
                if payload or addr != data_count:
                    raise DomainFormatError("S-record count mismatch")
        return AddressImage("srec",memory,start,count)

    @staticmethod
    def parse_uf2(data: bytes, max_image_bytes: int = 64*1024*1024) -> UF2Image:
        if not data or len(data)%512:
            raise DomainFormatError("UF2 length must be a non-zero multiple of 512")
        blocks, expected, family = {}, None, None
        payload_total = 0
        for off in range(0,len(data),512):
            b=data[off:off+512]
            m0,m1,flags,addr,n,no,total=struct.unpack_from("<7I",b,0)
            mend=struct.unpack_from("<I",b,508)[0]
            if (m0,m1,mend)!=(0x0A324655,0x9E5D5157,0x0AB16F30):
                raise DomainFormatError(f"UF2 magic mismatch in block {off//512}")
            if n>476 or total==0 or no>=total:
                raise DomainFormatError("invalid UF2 payload or block numbering")
            if expected is None:
                expected=total
            elif total!=expected:
                raise DomainFormatError("inconsistent UF2 total block count")
            if no in blocks:
                raise DomainFormatError("duplicate UF2 block number")
            fam=struct.unpack_from("<I",b,28)[0] if flags&0x2000 else None
            if fam is not None:
                if family is not None and family!=fam:
                    raise DomainFormatError("inconsistent UF2 family IDs")
                family=fam
            if addr + n > 0x100000000:
                raise DomainFormatError("UF2 target address range overflows 32-bit address space")
            payload_total += n
            if payload_total > max_image_bytes:
                raise DomainFormatError("UF2 aggregate payload exceeds configured image limit")
            blocks[no]=(addr,b[32:32+n])
        if len(blocks)!=expected or set(blocks)!=set(range(expected)):
            raise DomainFormatError("UF2 block set is incomplete")
        memory={}
        for no in sorted(blocks):
            addr,payload=blocks[no]
            for j,value in enumerate(payload):
                a=addr+j
                if a in memory and memory[a]!=value:
                    raise DomainFormatError(f"conflicting UF2 overlap at 0x{a:x}")
                memory[a]=value
        return UF2Image(family,expected,memory)

    @staticmethod
    def parse_dtb_header(data: bytes) -> DTBHeader:
        if len(data)<40:
            raise DomainFormatError("truncated FDT header")
        magic,total,os,ostr,orr,version,last,boot,ss,sz=struct.unpack_from(">10I",data,0)
        if magic!=0xD00DFEED:
            raise DomainFormatError("invalid FDT magic")
        if total<40 or total>len(data):
            raise DomainFormatError("invalid FDT total size")
        if version<16 or last>version:
            raise DomainFormatError("unsupported FDT version relationship")
        for off,size,name in ((os,sz,"structure"),(ostr,ss,"strings")):
            if off<40 or off+size>total:
                raise DomainFormatError(f"FDT {name} block outside total size")
        if orr<40 or orr+16>total:
            raise DomainFormatError("FDT reserve map outside total size")
        return DTBHeader(total,os,ostr,orr,version,last,boot,sz,ss)

    @classmethod
    def validate_dtb_structure(cls, data: bytes, max_depth: int = 128, max_tokens: int = 1_000_000):
        h=cls.parse_dtb_header(data)
        pos,end,depth,tokens,max_seen,ended=h.structure_offset,h.structure_offset+h.structure_size,0,0,0,False
        while pos+4<=end and tokens<max_tokens:
            token=struct.unpack_from(">I",data,pos)[0]
            pos+=4; tokens+=1
            if token==1:
                nul=data.find(b"\x00",pos,end)
                if nul<0:
                    raise DomainFormatError("unterminated FDT node name")
                pos=(nul+4)&~3; depth+=1; max_seen=max(max_seen,depth)
                if depth>max_depth:
                    raise DomainFormatError("FDT nesting depth limit exceeded")
            elif token==2:
                depth-=1
                if depth<0:
                    raise DomainFormatError("FDT END_NODE without BEGIN_NODE")
            elif token==3:
                if pos+8>end:
                    raise DomainFormatError("truncated FDT property header")
                length,nameoff=struct.unpack_from(">II",data,pos); pos+=8
                if nameoff>=h.strings_size or pos+length>end:
                    raise DomainFormatError("FDT property outside bounds")
                pos=(pos+length+3)&~3
                if pos>end:
                    raise DomainFormatError("FDT property padding outside bounds")
            elif token==4:
                pass
            elif token==9:
                if depth!=0:
                    raise DomainFormatError("FDT END with unclosed nodes")
                ended=True
                break
            else:
                raise DomainFormatError(f"unknown FDT structure token 0x{token:x}")
        if not ended:
            raise DomainFormatError("FDT structure lacks END token or exceeded token budget")
        return {"tokens":tokens,"max_depth":max_seen,"structure_bytes":h.structure_size}
