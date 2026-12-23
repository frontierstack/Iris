"""AWS CloudTrail parser (JSON {"Records":[...]} or JSON lines)."""
from __future__ import annotations

from typing import Any, Iterable, Iterator, Optional

import orjson

from ..normalize import parse_ts
from .base import BaseParser, ParsedEvent, flatten
from .jsonl import json_documents, unfinished

_SENSITIVE = {
    "ConsoleLogin", "CreateAccessKey", "DeleteTrail", "StopLogging", "UpdateTrail", "PutBucketPolicy",
    "CreateUser", "AttachUserPolicy", "PutUserPolicy", "AssumeRole", "GetSecretValue", "CreateLoginProfile",
    "DeleteAccessKey", "AuthorizeSecurityGroupIngress", "DisableKey", "ScheduleKeyDeletion",
}


def _iter_records(lines: Iterable[str]) -> Iterator[tuple[Optional[dict[str, Any]], str]]:
    for obj, raw in json_documents(lines):
        recs = obj.get("Records") if isinstance(obj, dict) else obj
        if isinstance(recs, list):
            for rec in recs:
                yield (rec if isinstance(rec, dict) else None), orjson.dumps(rec).decode()
        else:
            yield (obj if isinstance(obj, dict) else None), raw


def _dict(v: object) -> dict[str, Any]:
    return v if isinstance(v, dict) else {}


class CloudTrailParser(BaseParser):
    name = "AWS CloudTrail"
    family = "aws.cloudtrail"
    chunkable = True

    @staticmethod
    def unfinished(lines: list[str]) -> int:
        return unfinished(lines)

    def sniff(self, sample: list[str], filename: str = "", head: bytes = b"") -> float:
        lines = sample[:200]
        text = "\n".join(lines)
        if '"eventSource"' not in text and '"eventName"' not in text:
            return 0.0
        # A CloudTrail file is a JSON DOCUMENT. Merely MENTIONING the AWS keys is not evidence of that —
        # this scores off distinct keys found anywhere in the sample, so a chat transcript or a ticket
        # export that QUOTES one record scores 1.0 and outranks JSONL. That is the same mistake EvtxParser
        # made with "<Event", and unlike syslog/nginx there is no backstop: this parser never emits
        # `parse_error`, so registry's trial parse can never demote it. Require the sample to actually
        # START as JSON, which every real CloudTrail export does ({"Records":[…]} or one object per line).
        first = next((l.lstrip("﻿ \t") for l in lines if l.strip()), "")
        if not first.startswith(("{", "[")):
            return 0.0
        score = 0.0
        for key in ('"eventVersion"', '"eventTime"', '"eventSource"', '"eventName"', '"awsRegion"', '"userIdentity"', '"sourceIPAddress"'):
            if key in text:
                score += 1
        conf = 0.5 + 0.5 * (score / 7)
        if '"Records"' in text:
            conf = min(1.0, conf + 0.05)
        return round(min(1.0, conf), 3)

    def parse(self, lines: Iterable[str]) -> Iterator[ParsedEvent]:
        for rec, raw in _iter_records(lines):
            if rec is None:
                yield ParsedEvent(raw=raw, msg=raw[:200], fields={"parse_error": "json"})
                continue
            fields = flatten(rec)
            name = str(rec.get("eventName") or "")
            ident = _dict(rec.get("userIdentity"))
            sess = _dict(_dict(ident.get("sessionContext")).get("sessionIssuer"))
            user = str(ident.get("userName") or sess.get("userName") or str(ident.get("arn") or "").split("/")[-1]
                       or ident.get("type") or "")
            fields["userIdentity.userName"] = user
            region = str(rec.get("awsRegion") or "")
            fields["region"] = region
            fields["eventName"] = name
            ip = str(rec.get("sourceIPAddress") or "")
            fields["sourceIPAddress"] = ip
            err = rec.get("errorCode")
            resp = _dict(rec.get("responseElements"))
            mfa = _dict(rec.get("additionalEventData")).get("MFAUsed")
            if mfa is not None:
                fields["MFAUsed"] = str(mfa)
            fields["errorCode"] = str(err or "—")
            sev = None
            msg = name
            if name == "ConsoleLogin":
                result = resp.get("ConsoleLogin") or "Success"
                fields["result"] = str(result)
                msg = f"ConsoleLogin {result}" + (" — MFA not used" if str(mfa).lower() == "no" else "")
            elif name == "CreateAccessKey":
                key = str(_dict(resp.get("accessKey")).get("accessKeyId") or "")
                fields["accessKeyId"] = key
                fields["result"] = "Denied" if err else "Success"
                target = ""
                if isinstance(rec.get("requestParameters"), dict):
                    target = str(rec["requestParameters"].get("userName", ""))
                fields["target.user"] = target or user
                short = f"{key[:4]}…{key[-4:]}" if len(key) > 8 else key
                msg = f"CreateAccessKey — new long-lived key {short}" if not err else f"CreateAccessKey attempted — {err}"
            elif err:
                fields["result"] = "Denied" if "Denied" in str(err) else str(err)
                msg = f"{name} attempted — {err}"
                sev = "medium"
            else:
                fields["result"] = "Success"
                if isinstance(rec.get("requestParameters"), dict):
                    rp = rec["requestParameters"]
                    detail = rp.get("bucketName") or rp.get("userName") or rp.get("name") or rp.get("roleArn") or rp.get("instanceId") or ""
                    if detail:
                        msg = f"{name} {detail}"
            if name in _SENSITIVE and sev is None:
                sev = "medium"
            yield ParsedEvent(raw=raw, msg=msg, ts=parse_ts(str(rec.get("eventTime") or "")), ts_text=str(rec.get("eventTime") or ""),
                              host=region, user=user, sev=sev, fields=fields)
