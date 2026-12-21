"""Privacy helpers for the browser agent.

A task's goal is what the agent must execute, so the worker keeps the original
text only in memory for the model.  What goes to disk, to the API and to the
audit report is the masked form: passwords, phone numbers, resident numbers,
card numbers, birth dates and name-labelled values become ***.

Two things are kept exactly as written because the agent needs them and they
carry no value by themselves:

* ``{{vault:...}}`` placeholders (the value is decrypted only at typing time),
* ordinary URLs (so a goal's address is never broken by the masking).
"""
from __future__ import annotations

import re

MASK = "***"
_OPEN, _CLOSE = "\ue000", "\ue001"
_SENT_RX = re.compile(_OPEN + r"\d+" + _CLOSE)

VAULT_TAG_RX = re.compile(r"\{\{\s*vault\s*:[^{}\n]{1,300}?\}\}", re.I)
URL_RX = re.compile(r"https?://[^\s<>\"']+", re.I)

# 010-1234-5678, 01012345678, 010.1234.5678, 011-123-4567
PHONE_RX = re.compile(r"(?<!\d)01[016789][-.\s]?\d{3,4}[-.\s]?\d{4}(?!\d)")
# 850820-1234567 (resident registration number)
RRN_RX = re.compile(r"(?<!\d)\d{6}-[1-9]\d{6}(?!\d)")
# 1234-5678-9012-3456 / 1234 5678 9012 3456 / 1234567890123456 / Amex 4-6-5
CARD_RX = re.compile(
    r"(?<!\d)(?:\d{4}[- ]?){3}\d{4}(?!\d)"
    r"|(?<!\d)\d{4}[- ]\d{6}[- ]\d{5}(?!\d)")

# 비밀번호 / 비번 / 패스워드 / password / passwd / pwd / pw  (+ optional
# label words like 재입력, 칸, 란, 필드 — possibly several) then a separator
# (: = 은 는 이 가 을 를 으로 로) then a value.
PW_RX = re.compile(
    r"(?i)(?P<key>비밀\s*번호|비번|패스워드|password|passwd|pwd|(?<![A-Za-z])pw(?![A-Za-z]))"
    r"(?P<mid>\s*(?:(?:재\s*입력|재\s*확인|확인|입력|칸|란|필드)\s*)*"
    r"(?:[:=：]|은|는|이|가|을|를|으로|로)?\s*)"
    r"(?P<val>\"[^\"\n]{1,100}\"|'[^'\n]{1,100}'|[^\s,;，、()\[\]{}]{2,100})")

# A line that was already masked by an older pass can carry the value after
# the *** marker (e.g. "비밀번호 재입력 *** hunter2").  Catch that leftover so
# a re-run of the cleanup always ends with no plaintext.
PW_LEFTOVER_RX = re.compile(
    r"(?i)(?P<key>비밀\s*번호|비번|패스워드|password|passwd|pwd|(?<![A-Za-z])pw(?![A-Za-z]))"
    r"(?P<mid>[^\n]{0,40}?\*\*\*)[ \t]+"
    r"(?P<val>[^\s,;，、()\[\]{}]{2,80})")

# 생년월일 1985-08-20 / 생일 1985.08.20 / 생년월일 850820
BIRTH_KEY_RX = re.compile(
    r"(?i)(생년월일|생일|출생일|birthday|birth\s*date|birthdate|date\s*of\s*birth|\bdob\b)")
BIRTH_DATE_RX = re.compile(
    r"(?<!\d)(?:\d{4}\s*[-./년]\s*\d{1,2}\s*[-./월]\s*\d{1,2}(?:\s*일)?"
    r"|\d{1,2}\s*월\s*\d{1,2}\s*일)(?!\d)")
SIX_DIGIT_RX = re.compile(r"(?<!\d)\d{6}(?!\d)")

# 이름 정호영 / 성명: 정호영 / 이름은 김철수
# The same words also label a part of a page ("링크 이름", "버튼 이름") or are
# followed by an ordinary adverb ("이름을 모두 알려 주세요"): masking those ate
# the instruction itself, so 2.4.2 keeps them.
NAME_RX = re.compile(
    r"(?i)(?P<key>이름|성명|성함)(?P<mid>\s*(?:[:=：]|은|는|이|가|을|를)?\s*)"
    r"(?P<val>[가-힣]{2,4})(?=[\s,，、()\[\]/.!?\n]|$)")
NAME_STOP = {
    "입력", "선택", "확인", "기재", "변경", "수정", "표시", "삭제", "저장",
    "필드", "칸", "란", "값을", "없음", "미입력", "필수", "성명", "이름",
    "해라", "한다", "하세요", "적어", "써라", "쓰기",
    # words an instruction puts after 이름, never a person's name
    "모두", "전부", "각각", "하나", "전체", "그대로", "정확히", "자세히",
    "알려", "인용", "나열", "목록", "내용", "위치", "주소", "번호", "개수",
    # 2026-12-21: '이름이 들어간 파일' masked 들어간 and scrubbed it from the answer
    "들어간", "들어가는", "들어있는", "들어있다", "들어있음", "포함된", "포함하는", "포함",
    "가진", "가졌", "가지고", "검색", "검색해", "찾기", "찾는", "나오는", "나온",
    "언급된", "적힌", "쓰인", "있는", "없는", "있는지", "없는지", "뭐야", "뭔지",
}
# A word that names a page element rather than a person, right before 이름.
NAME_LABEL_PRE = {
    "링크", "버튼", "메뉴", "페이지", "파일", "게시판", "항목", "제목",
    "상품", "화면", "탭", "게시글", "목록", "사이트", "앱", "프로그램",
    "폴더", "이미지", "영상", "노래", "곡", "책", "영화", "노선", "정류장",
    "가게", "업체", "제품", "카테고리", "입력", "칸", "란", "필드",
}
PW_STOP = {
    "field", "input", "box", "page", "wrong", "forgot", "reset", "label",
    "button", "form", "screen", "placeholder", "icon", "link", "type",
    "text", "check", "exists", "visible", "required", "optional",
}
PW_LABELS = {
    "재입력", "재확인", "확인", "입력", "칸", "란", "필드",
    "입력칸", "입력란", "입력창", "입력폼", "입력부", "확인칸", "확인란",
    "재입력칸", "재확인칸", "폼", "창", "화면", "버튼", "수단", "항목",
    "목록", "영역", "메뉴", "링크", "페이지", "방식", "방법", "유무",
    "여부", "찾기", "변경", "수정", "안내", "표시", "노출", "저장",
    "없음", "있음",
}
_KO_PARTICLES = (
    "으로", "이나", "인지", "부터", "까지",
    "은", "는", "이", "가", "을", "를", "의", "에", "로", "과", "와", "도", "만", "나",
)


def _is_pw_label(core: str) -> bool:
    if core in PW_LABELS:
        return True
    for p in _KO_PARTICLES:
        if core.endswith(p) and len(core) > len(p) and core[:-len(p)] in PW_LABELS:
            return True
    return False


def _protect(stash: list, text: str) -> str:
    stash.append(text)
    return "%s%d%s" % (_OPEN, len(stash) - 1, _CLOSE)


def _restore(text: str, stash: list) -> str:
    for i, s in enumerate(stash):
        text = text.replace("%s%d%s" % (_OPEN, i, _CLOSE), s)
    return text


def _note(found: list, value: str) -> None:
    v = str(value or "").strip()
    if len(v) >= 2 and v not in found:
        found.append(v)


def _looks_secret(value: str) -> bool:
    """A token that could be a credential, rather than a Korean sentence word."""
    v = str(value or "").strip("*•.:")
    return bool(v) and not re.search(r"[가-힣]", v) and bool(re.search(r"[A-Za-z0-9]", v))


def _mask_simple(rx: re.Pattern, text: str, found: list) -> str:
    def repl(m: re.Match) -> str:
        val = m.group(0)
        if _OPEN in val:          # a protected URL or vault tag
            return val
        _note(found, val)
        return MASK
    return rx.sub(repl, text)


def _mask_birth(text: str, found: list) -> str:
    out = []
    for line in text.split("\n"):
        key = BIRTH_KEY_RX.search(line)
        if key:
            start = key.end()
            tail = line[start:start + 90]
            rest = line[start + 90:]
            def repl(m: re.Match) -> str:
                if _OPEN in m.group(0):
                    return m.group(0)
                _note(found, m.group(0))
                return MASK
            tail = BIRTH_DATE_RX.sub(repl, tail)
            tail = SIX_DIGIT_RX.sub(repl, tail)
            line = line[:start] + tail + rest
        out.append(line)
    return "\n".join(out)


def _mask_password(text: str, found: list) -> str:
    def repl(m: re.Match) -> str:
        val = m.group("val")
        quoted = val[:1] in "\"'" and val[-1:] == val[:1]
        core = val[1:-1] if quoted else val
        if (_OPEN in val or val.lower() in PW_STOP or _is_pw_label(core)
                or not core.strip("*•.:")):
            return m.group(0)
        if not quoted and not re.search(r"[:=：]", m.group("mid")) and re.fullmatch(r"[가-힣]+", core):
            return m.group(0)
        if not core:
            return m.group(0)
        _note(found, core)
        return m.group("key") + m.group("mid") + (val[0] + MASK + val[0] if quoted else MASK)

    text = PW_RX.sub(repl, text)

    def leftover(m: re.Match) -> str:
        val = m.group("val")
        if (_OPEN in val or val.lower() in PW_STOP or _is_pw_label(val)
                or not _looks_secret(val)):
            return m.group(0)
        _note(found, val)
        return m.group("key") + m.group("mid") + " " + MASK

    return PW_LEFTOVER_RX.sub(leftover, text)


def _mask_name(text: str, found: list) -> str:
    def repl(m: re.Match) -> str:
        val = m.group("val")
        if val in NAME_STOP or val.endswith(("해라", "한다", "하세요")):
            return m.group(0)
        pre = re.search(r"([가-힣]{2,6})\s*$", text[:m.start()])
        if pre and pre.group(1) in NAME_LABEL_PRE:
            # "링크 이름을 모두 알려" · "버튼 이름을 인용해" — the 이름 belongs to
            # a page element, not to a person: masking it only hid the task.
            return m.group(0)
        _note(found, val)
        return m.group("key") + m.group("mid") + MASK
    return NAME_RX.sub(repl, text)


def mask_goal(text: str) -> tuple[str, list[str]]:
    """Return ``(masked_text, secret_values)`` for one goal string.

    ``secret_values`` are the exact original strings that were replaced, so the
    caller can also scrub copies that the model typed into step logs.
    """
    raw = str(text or "")
    stash: list[str] = []
    work = VAULT_TAG_RX.sub(lambda m: _protect(stash, m.group(0)), raw)
    work = URL_RX.sub(lambda m: _protect(stash, m.group(0)), work)
    found: list[str] = []
    work = _mask_birth(work, found)
    work = _mask_simple(RRN_RX, work, found)
    work = _mask_simple(PHONE_RX, work, found)
    work = _mask_simple(CARD_RX, work, found)
    work = _mask_password(work, found)
    work = _mask_name(work, found)
    return _restore(work, stash), found


def scrub_values(text: str, values: list[str]) -> str:
    """Replace already-known secret values inside a stored line."""
    s = str(text if text is not None else "")
    for v in values:
        if v and len(v) >= 2:
            s = s.replace(v, MASK)
    return s
