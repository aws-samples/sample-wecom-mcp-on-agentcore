#!/usr/bin/env python3
"""
Convert wecom-cli `--schema` output into MCP tool definitions.

Why this is needed: wecom-cli's `$ref` uses **bare names** ("$ref": "SchedulesCreateReq"),
not the standard "#/$defs/SchedulesCreateReq". JSON Schema validators (inputSchema is validated
against Draft 7) cannot resolve bare names, so the references must be inlined into a self-contained schema.

Only the request side is kept: the response schema and unreferenced type definitions are all dropped.
This is why the inputSchema is much smaller than the full `--schema` output.

Usage:
  python3 to_mcp_schema.py <schemas_dir> [--tier1 list_file]
"""
import json
import os
import sys

MAX_DEPTH = 12          # guards against reference cycles; anything deeper degrades to a loose object
NAME_PREFIX = "wecom_"

# Structural constraint of the remote MCP transport (found while testing with Quick Desktop on 2026-08-27):
# the agent is isolated from the container filesystem and cannot put files into the container, so every method
# that can only take its content from a local file path is unusable. They are not removed from the catalog
# (they can still be discovered, and some may have a media_id route), but the description must say so clearly.
# Otherwise the model keeps trying to pass paths and failing. In testing, Quick tried to write content into a
# smart document by first misusing doc.contents.append, then trying pages.overwrite with a path, and only after
# three rounds found the one method that works, smartpage.blocks.update(mdx).
FILE_PATH_PARAMS = {"file_path", "content_path"}
INLINE_ALTS = {"mdx", "content", "media_id", "file_content_media", "cells", "csv_data", "file_content"}

# Alternative-route hints for key methods. The key is the method name prefix; the value says which route to take.
# NOTE: these values are written into tool descriptions in mcp-tools.json; do not change them here.
REDIRECT_HINTS = {
    "smartpage.pages.append": "改用 wecom_smartpage_blocks_update（method=append + mdx 内联 Markdown）",
    "smartpage.pages.overwrite": "改用 wecom_smartpage_blocks_update（method=replace/append + mdx 内联 Markdown）",
    "smartpage.import": "改用 wecom_smartpage_create 建文档，再用 wecom_smartpage_blocks_update 写 mdx 内容",
    "smartsheet.import": "只能走 media_id；而 media_id 需先上传本地文件，远程 MCP 下同样不可得",
    "disk.files.upload": "只能走 file_content_media（media_id）；远程 MCP 下无法上传本地文件取得 media_id",
    "media.upload": "若只是要把文本内容写入文档，直接用 wecom_smartpage_blocks_update(mdx) 或 wecom_doc_contents_append(content)，无需上传文件。",
}

# Document types are easily confused: doc.* is the Word-style online document, smartpage.* is the smart document,
# smartsheet.* is the smart sheet. In testing the model used doc.contents.append on a smartpage docid and failed.
# NOTE: these values are written into tool descriptions in mcp-tools.json; do not change them here.
DOCTYPE_WARNINGS = {
    "doc.contents.append": "仅适用于 Word 在线文档（doc）。写智能文档请用 wecom_smartpage_blocks_update，写智能表格请用 wecom_smartsheet_records_* 。",
    "doc.contents.get": "仅适用于 Word 在线文档（doc）。读智能文档请用 wecom_smartpage_pages_get。",
    "doc.contents.overwrite": "仅适用于 Word 在线文档（doc）。改智能文档请用 wecom_smartpage_blocks_update。",
}


def annotate_description(method, desc, prop_names):
    """Write the structural constraints of remote MCP into the tool description so the model picks the right route the first time.

    The appended notes are product data seen by MCP clients and are matched elsewhere; keep them unchanged.
    """
    notes = []
    fp = prop_names & FILE_PATH_PARAMS
    if fp:
        alts = prop_names & INLINE_ALTS
        hint = REDIRECT_HINTS.get(method)
        if not alts:
            notes.append("【远程 MCP 下不可用】本方法只能通过容器内本地文件路径提供内容，"
                         "Agent 无法把文件放入容器。" + (hint or "请寻找支持内联内容参数的同类方法。"))
        else:
            notes.append(f"【注意】{'/'.join(sorted(fp))} 在远程 MCP 下不可用（Agent 无法把文件放入容器），"
                         f"请改用内联参数 {'/'.join(sorted(alts))}。" + (hint or ""))
    if method in DOCTYPE_WARNINGS:
        notes.append("【文档类型】" + DOCTYPE_WARNINGS[method])
    return desc + ("\n\n" + "\n".join(notes) if notes else "")



def inline(node, defs, depth=0, seen=None):
    """Recursively inline bare-name $ref. seen holds the type names already expanded on the current branch; a cycle degrades the node.

    The fallback description strings below end up in mcp-tools.json; keep them unchanged.
    """
    if seen is None:
        seen = frozenset()
    if depth > MAX_DEPTH:
        return {"type": "object", "description": "（嵌套过深，已省略；用 wecom_invoke 传完整 JSON）"}
    if not isinstance(node, dict):
        return node

    ref = node.get("$ref")
    if ref:
        if ref in seen:
            # Cycle: stop expanding, keep a description so the model knows this is a recursive structure
            return {"type": "object",
                    "description": node.get("description", f"递归结构 {ref}")}
        target = defs.get(ref)
        if target is None:
            # Dangling reference: the CLI-side schema is incomplete, so degrade instead of crashing
            return {"type": node.get("type", "object"),
                    "description": node.get("description", f"未解析的类型 {ref}")}
        merged = inline(target, defs, depth + 1, seen | {ref})
        # The description at the reference site wins (it is closer to the field's meaning)
        if node.get("description") and isinstance(merged, dict):
            merged = {**merged, "description": node["description"]}
        return merged

    out = {}
    for k, v in node.items():
        if k == "properties" and isinstance(v, dict):
            out[k] = {pk: inline(pv, defs, depth + 1, seen) for pk, pv in v.items()}
        elif k == "items":
            out[k] = inline(v, defs, depth + 1, seen)
        elif k in ("anyOf", "oneOf", "allOf") and isinstance(v, list):
            out[k] = [inline(x, defs, depth + 1, seen) for x in v]
        else:
            out[k] = v
    return out


def to_tool(doc):
    """{method, description, request:{$ref}, schemas:{...}} → MCP tool definition"""
    method = doc["method"]
    defs = doc.get("schemas", {})
    schema = inline(doc.get("request", {}), defs)
    if schema.get("type") != "object":
        schema = {"type": "object", "properties": {}}
    schema.setdefault("properties", {})
    # Draft 7: required must be an array at the root (wecom-cli already emits it that way; this is only a safeguard)
    if "required" in schema and not isinstance(schema["required"], list):
        del schema["required"]
    schema["additionalProperties"] = False
    return {
        "name": NAME_PREFIX + method.replace(".", "_"),
        "description": annotate_description(
            method, doc.get("description", ""), set(schema["properties"])),
        "inputSchema": schema,
    }


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    root = sys.argv[1]
    mdir = os.path.join(root, "methods")
    tier1 = set()
    if "--tier1" in sys.argv:
        with open(sys.argv[sys.argv.index("--tier1") + 1]) as f:
            tier1 = {l.strip() for l in f if l.strip() and not l.startswith("#")}

    tools, full_sz, in_sz, errs = {}, {}, {}, []
    for fn in sorted(os.listdir(mdir)):
        if not fn.endswith(".json"):
            continue
        path = os.path.join(mdir, fn)
        doc = json.load(open(path))
        name = doc.get("method", fn[:-5])
        full_sz[name] = len(json.dumps(doc, ensure_ascii=False, separators=(",", ":")))
        try:
            t = to_tool(doc)
        except Exception as e:                      # noqa: BLE001
            errs.append((name, repr(e)[:80]))
            continue
        tools[name] = t
        in_sz[name] = len(json.dumps(t, ensure_ascii=False, separators=(",", ":")))

    with open(os.path.join(root, "mcp-tools.json"), "w") as f:
        json.dump(tools, f, ensure_ascii=False, indent=2)

    tot_full, tot_in = sum(full_sz.values()), sum(in_sz.values())
    print(f"converted {len(tools)}/{len(full_sz)} methods"
          + (f", {len(errs)} failed" if errs else ", no failures"))
    print(f"--schema full (compact) {tot_full/1024:.0f} KB → MCP inputSchema {tot_in/1024:.0f} KB "
          f"(reduced to {tot_in/tot_full*100:.0f}%)")
    if tier1:
        t1 = sum(in_sz[n] for n in tier1 if n in in_sz)
        t2 = tot_in - t1
        miss = [n for n in tier1 if n not in in_sz]
        print(f"\nTier1 {len(tier1)-len(miss)} always loaded: {t1/1024:.0f} KB ≈ {t1/4/1024:.0f}K tokens")
        print(f"Tier2 {len(in_sz)-len(tier1)+len(miss)} on demand: {t2/1024:.0f} KB (discover/invoke, not always loaded)")
        if miss:
            print(f"methods in the list that do not exist: {miss}")
    print("\nTop 10 inputSchema by size:")
    for n, s in sorted(in_sz.items(), key=lambda kv: -kv[1])[:10]:
        print(f"  {s/1024:6.1f} KB  (full {full_sz[n]/1024:5.1f})  {n}")
    for n, e in errs:
        print(f"  ERR {n}: {e}")


if __name__ == "__main__":
    main()
