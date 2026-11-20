# docs.awk turns README.md into the pages of the documentation site; see
# scripts/docs.sh. It reads README.md twice: the first pass notes which page
# every heading ends up on, the second writes the pages.
#
#   - every "## " section is a page (its heading the page's title); the
#     table of contents is left out, the site has its own; the vision and
#     the highlights stay on the start page with the introduction
#   - a link to a heading on another page points to that page
#   - a link to a file in the repository points to the repository
#   - GitHub's alerts (> [!NOTE]) become admonitions
#   - ./docs/ in image paths is dropped: the images sit next to the pages
#   - HTML images become Markdown ones, so MkDocs points them right from
#     every page; one from elsewhere becomes a link (or is left out)
#   - <details> becomes a collapsible admonition whose Markdown is rendered
#   - the badges are left out: they are images from elsewhere

function slug(s,   t) { # as GitHub makes them
  t = tolower(s)
  gsub(/[^a-z0-9 _-]/, "", t)
  gsub(/ /, "-", t)
  return t
}

function pagefor(title) {
  if (title == "Table of contents") return "-"
  if (title == "Tempeh's vision" || title == "Highlights") return "index"
  return slug(title)
}

function isfence(l) { return l ~ /^[ \t]*```/ }
function isheading(l) { return l ~ /^(##|###|####) / }

function links(l,   res, pre, tgt, a) {
  res = ""
  while (match(l, /\]\([^) ]+\)/)) {
    pre = substr(l, 1, RSTART + 1)
    tgt = substr(l, RSTART + 2, RLENGTH - 3)
    l = substr(l, RSTART + RLENGTH)
    if (tgt ~ /^#/) {
      a = substr(tgt, 2)
      if ((a in anchor) && anchor[a] != page) tgt = anchor[a] ".md" tgt
    } else if (tgt !~ /^[a-z]+:/) {
      sub(/^\.\//, "", tgt)
      tgt = repo "/" tgt
    }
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

# A checkout with CRLF line ends (git's core.autocrlf on Windows) reads as
# the same README: "## Table of contents\r" must still be the table.
{ sub(/\r$/, "") }

FNR == NR { # pass 1
  if (isfence($0)) { infence = !infence; next }
  if (infence) next
  if ($0 ~ /^## /) page = pagefor(substr($0, 4))
  if (page == "") page = "index"
  if (isheading($0)) {
    h = $0
    sub(/^#+ /, "", h)
    anchor[slug(h)] = page
  }
  next
}

FNR == 1 { infence = 0; inalert = 0; indetails = 0; page = "index" }

{ # pass 2
  line = $0
  fence = isfence(line)
  if (!infence && !fence && isheading(line)) {
    if (line ~ /^## /) page = pagefor(substr(line, 4))
    if (page != "index") line = substr(line, 2) # one level up: the section is the page
  }
  if (fence) infence = !infence
  if (page == "-") next
  if (line ~ /img\.shields\.io/) next # badges: images from elsewhere
  if (!infence && !fence) {
    if (line ~ /^ *<\/?p( align="center")?>$/) next
    line = links(line)
    gsub(/\.\/docs\//, "", line)
    if (line ~ /<img /) line = img(line)
    if (line ~ /^<br *\/?>$/) next
    line = details(line)
    line = alert(line)
  }
  file = out "/" page ".md"
  if (!(file in seen)) { seen[file] = 1; pages = pages " " page }
  print line > file
}

END { print pages > (out "/.pages") }
