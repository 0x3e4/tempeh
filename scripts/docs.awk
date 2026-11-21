# docs.awk turns a page of docs/ into the page MkDocs renders; see
# scripts/docs.sh. The pages are written in GitHub's Markdown, so each reads
# on GitHub as it is; this makes the few things MkDocs reads otherwise:
#
#   - GitHub's alerts (> [!NOTE]) become admonitions
#   - HTML images become Markdown ones, so MkDocs points them right from
#     every page; one from elsewhere becomes a link (or is left out)
#   - <details> becomes a collapsible admonition whose Markdown is rendered
#   - a link out of docs/ (../deploy/tempeh.yaml) points to the repository
#   - the badges are left out: they are images from elsewhere
#
# Links between pages (quick-start.md#docker) stay as they are: MkDocs and
# GitHub both follow them, and the strict build checks every one.

function isfence(l) { return l ~ /^[ \t]*```/ }

function links(l,   res, pre, tgt) {
  res = ""
  while (match(l, /\]\([^) ]+\)/)) {
    pre = substr(l, 1, RSTART + 1)
    tgt = substr(l, RSTART + 2, RLENGTH - 3)
    l = substr(l, RSTART + RLENGTH)
    if (tgt ~ /^\.\.\//) tgt = repo "/" substr(tgt, 4)
    res = res pre tgt ")"
  }
  return res l
}

function alert(l,   kind) {
  if (l ~ /^> \[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]/) {
    kind = substr(l, 5)
    sub(/\].*/, "", kind)
    inalert = 1
    return "!!! " map[kind]
  }
  if (inalert) {
    if (l ~ /^>/) {
      sub(/^> ?/, "", l)
      return "    " l
    }
    inalert = 0
  }
  return l
}

function attr(l, name,   v) {
  if (!match(l, name "=\"[^\"]*\"")) return ""
  v = substr(l, RSTART + length(name) + 2, RLENGTH - length(name) - 3)
  return v
}

# An HTML image as Markdown: ![alt](src), with its width unless it is 100%.
# An image from elsewhere would load from there: its link stays, as text.
function img(l,   src, alt, w, href) {
  src = attr(l, "src"); alt = attr(l, "alt"); w = attr(l, "width")
  if (src ~ /^[a-z]+:/) {
    href = attr(l, "href")
    return href == "" ? "" : "[" alt "](" href ")"
  }
  return "![" alt "](" src ")" (w != "" && w !~ /%$/ ? "{ width=\"" w "\" }" : "")
}

# <details><summary>Title</summary> ... </details> as "??? abstract".
function details(l,   t) {
  if (l ~ /^<details>/) { indetails = 1; return "" }
  if (!indetails) return l
  if (l ~ /^<\/details>/) { indetails = 0; return "" }
  if (l ~ /^<summary>/) {
    t = l
    gsub(/<[^>]*>/, "", t)
    return "??? abstract \"" t "\""
  }
  if (l ~ /^<br *\/?>$/) return ""
  return l == "" ? "" : "    " l
}

BEGIN {
  map["NOTE"] = "note"; map["TIP"] = "tip"; map["IMPORTANT"] = "info"
  map["WARNING"] = "warning"; map["CAUTION"] = "danger"
}

# A checkout with CRLF line ends (git's core.autocrlf on Windows) reads the
# same.
{ sub(/\r$/, "") }

FNR == 1 {
  if (target != "") close(target)
  n = split(FILENAME, parts, "/")
  target = out "/" parts[n]
  infence = 0; inalert = 0; indetails = 0
}

{
  line = $0
  fence = isfence(line)
  if (fence) infence = !infence
  if (!infence && !fence) {
    if (line ~ /img\.shields\.io/) next # badges: images from elsewhere
    if (line ~ /^ *<\/?p( align="center")?>$/) next
    line = links(line)
    if (line ~ /<img /) line = img(line)
    if (line ~ /^<br *\/?>$/) next
    line = details(line)
    line = alert(line)
  }
  print line > target
}
