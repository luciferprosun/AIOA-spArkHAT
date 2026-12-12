# Ścieżka binarna PDF przez Git Data API (RECOVERY-13)

> AIOA Unified Live 24 holds the remote PDF actuator pending trusted owner key
> enrollment and one-use exact review in Guardian. The digest record discussed
> below is legacy scope metadata. Current deployment steps are in
> [the Unified Live 24 runbook](../../deploy/unified-aioa/LIVE24.md).

**Decyzja:** samodzielny artefakt PDF publikowany przez **Git Data API**
(`PdfArtifactPlan`), jako **osobny, wąsko zdefiniowany plan poza
kontraktem V1**, z tymi samymi bramkami co V1. Implementacja:
`runtime/mission/github_pdf_binary_path.py` (walidacja, fabryka, readback),
`PdfArtifactBlob` / `PdfArtifactPlan` w `runtime/mission/git_publish.py`,
`require_qualified_pdf_plan` w `runtime/mission/github_qualification.py`,
bramki w `runtime/mcp_bridge/github_remote.py` (mint, transport, readback)
i `runtime/meta_hackathon/github_write.py` (warrant, `_decode`).
Testy: `tests/test_recovery13_github_pdf.py`.

## 1. Wybrana ścieżka: Git Data API, osobny plan poza V1

Jeden PDF, zero plików tekstowych, bez wymogu dołączania
`agent-demo/duration_ms.py` + `agent-demo/duration_cases.py` (ten wymóg
dotyczył tylko starego `RemoteGitPlan` + `SparkReportBlob` na trasie
nie-V1 i znika wraz z nowym planem). Kolejność żądań jest ta sama, co
w `RemoteGitPlan.steps()`:

```
POST /git/blobs   (report_blob, base64)   -- ACK: SHA bloba
POST /git/trees   (tree, wpis PDF przez SHA, nie treść)
POST /git/commits (commit)
POST /git/refs    (branch aioa/pdf-<operation_id>)
GET  readback     (niezależny reader, stan COMMIT_VERIFIED_PR_MISSING)
POST /pulls       (draft PR: draft=True, maintainer_can_modify=False)
GET  readback     (COMMIT_AND_DRAFT_PR_VERIFIED + pdf_artifact)
```

Ścieżka docelowa w repo: `agent-demo/<nazwa>.pdf` (np. demo Zenodo:
`agent-demo/zenodo-21233163.pdf`). Branch: `aioa/pdf-<operation_id>`
(32-hex). Repo: demo `luciferprosun/AIOA-spArkHAT-Meta-Hackathon-2026`
(domyślnie) albo AIOA `luciferprosun/AIOA-spArkHAT`
(`aioa_repository=True`).

### Dlaczego osobny plan, a nie rozszerzenie V1

V1 (`GITHUB_REVIEWED_PATCH_COMMIT_PR_V1`) to kontrakt **recenzowanego
patcha tekstowego**: pliki `src/|docs/|examples/`, preimages
weryfikowane z drzewa, canonical diff, koperta review
(`require_review_operation`), operacje `ADD|MODIFY`. PDF jako binarium
nie ma ani preimages, ani diffa, ani sensownej treści do recenzji
liniowej — wciągnięcie go do V1 oznaczałoby poszerzenie koperty review
o wyjątek, który niczego nie recenzuje, i złamanie jej zamkniętego
kształtu (`"spark_report" not in plan`). Zamiast tego:

* `SelectedGitPlan` i `require_review_operation()` są **nietknięte** —
  PDF w V1 jest nadal jawnie zabroniony (`SelectedGitPlan.report = None`);
* `PdfArtifactPlan` jest podklasą `RemoteGitPlan` tylko po to, by
  ponownie użyć sprawdzonego transportu (kroki, ACK-e SHA, readback),
  ale z własnym schematem (`aioa.github-pdf-artifact-plan.v1`), własną
  klasą operacji (`GITHUB_PDF_ARTIFACT_COMMIT_PR_V1`), własnym
  prefiksem brancha i własnym zakresem kwalifikacji (`agent-demo/`,
  `ADD`);
* plan niesie **zero plików tekstowych** (`files == {}`), a PDF jest
  jedynym wpisem manifestu — nie da się go pomylić z recenzowanym
  patchem ani z załącznikiem do patcha.

## 2. Dlaczego nie Contents API

`BinaryContentsPlan` (RECOVERY-12) to jedno `PUT
/repos/{repo}/contents/{path}`. To wywołanie **tworzy plik i commituje
go prosto na wskazany branch**: nie ma draft PR, nie ma koperty review,
nie ma niezależnego readbacku przed uznaniem efektu. Dla publikacji
wymagającej zatwierdzenia to jest dokładnie ta właściwość, której nie
wolno mieć. Dlatego:

* **Decyzja: Contents API jest ODRZUCONE jako droga publikacji PDF**
  (stała `BINARY_CONTENTS_STATUS = "REJECTED"` w
  `github_pdf_binary_path.py`).
* Klasa `BinaryContentsPlan` **nie istnieje na tej linii** (plan
  Contents API z RECOVERY-12 został porzucony przy adaptacji na
  `a122ad8e`): odrzucenie dotyczy drogi publikacji i samego planu.
  Publikacja PDF przechodzi wyłącznie przez `PdfArtifactPlan`.

## 3. Limity PDF

| Bound | Wartość | Uzasadnienie |
|---|---|---|
| Rozmiar | 1–32768 B | Ten sam bound, który ma istniejący kształt binarny (`SparkReportBlob`) — nie wprowadzamy nowej klasy rozmiarów. ~4× zweryfikowany PDF demo Zenodo (8042 B); base64 to ~43692 znaki, w granicach limitów 32768 B używanych w łańcuchu. |
| Nagłówek / stopka | `%PDF-` … `%%EOF\n` | Ten sam kształt co `SparkReportBlob` i `modular_pdf.report_artifact`; odrzuca nie-PDF i ucięte pliki przed planowaniem i ponownie na readbacku. |
| Ścieżka | `agent-demo/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\.pdf` | Tylko katalog demo, bez `..`, bez innych katalogów. |
| Receipt | 64-hex `receipt_sha256` | Wiązanie z podpisanym receiptem źródła (Spark-report / Zenodo), jak `SparkReportBlob`. |
| Operacja | tylko `ADD`, create-only | Branch jest świeży, a `GitTreeSnapshot.add_files` odmawia ścieżki już istniejącej w bazie — PDF-a nie da się nadpisać ani podmienić. |

`LocalGitPlan` (≤8 plików × 8192 B, UTF-8, koniec `\n`) **nie jest
ruszany** — PDF to binarium i z definicji się w nim nie mieści
(test: `LocalGitPlan` odrzuca binarny PDF z `GIT_FILE_SCOPE_DENIED`).

## 4. Bramki — ten sam łańcuch co V1

PDF nigdy nie ląduje na branchu bez draft PR i review. Każdy HELD-gate
V1 ma swój odpowiednik dla PDF (ten sam kod odmowy:
`VERSIONED_MODIFY_ACTUATOR_QUALIFICATION`):

| Ogniwo | Mechanizm dla PDF |
|---|---|
| Kwalifikacja | `require_qualified_pdf_plan()` — rekord właściciela (`issue_qualification`) na dokładny zakres: repo, branch `aioa/pdf-`, ścieżki `agent-demo/`, operacja `ADD`, okno ważności; wygasły / cofnięty / podrobiony / za wąski rekord nie otwiera nic. |
| Mint credentiali | `GitHubAppCredentialSource.mint()` — dla `PdfArtifactPlan` wymaga kwalifikacji; bez niej odmawia przed jakąkolwiek konfiguracją. |
| Transport | `GitHubCreateOnly.__init__` — `LIVE` (i `PUBLIC_READ_ONLY`) tylko z kwalifikacją; `OFFLINE_FIXTURE` zachowuje historyczne przyzwolenie bez kwalifikacji, jak dla V1. |
| Dispatch (Guardian) | `CoreRemoteGitRoute.dispatch()` — sprawdza kwalifikację (argument albo zatrzymaną na trasie), potem dopiero `CoreServiceGuard.dispatch_registered_remote_git`. |
| Warrant właściciela | `github_write._warrant()` — dla `PdfArtifactPlan` wymaga kwalifikacji; dalej warrant USD0, okno ≤300 s, jak dla V1. |
| COMMIT → PUSH → DRAFT PR | `GitHubCreateOnly.execute()` — kroki `report_blob/tree/commit/branch`, każdy z ACK-checkiem SHA, brak retry; dla PDF wymagany **niezależny reader** (`OFFLINE_FIXTURE`, bez credentiali), jak dla `SelectedGitPlan`. |
| Niezależny readback | `readback()` — GET-y: repo, head, commit, drzewo, każdy blob z manifestu (encoding base64, blob SHA, rozmiar, SHA-256) **plus** kształt `%PDF-`/`%%EOF\n` na odczytanych bajtach; potem re-aplikacja PDF na niezależnie odczytanym drzewie bazowym i weryfikacja PR (draft, open, nie-merged, tytuł/body, head/base SHA). Wynik niesie `pdf_artifact` (ścieżka, SHA-256, blob SHA, rozmiar, receipt). |
| Audyt / budżet | Jak dla pozostałych planów: trwały marker `begin_step` na krok, limit 48 żądań API, `write_retry_limit: 0`, zapis wyniku przez trasę Core (`_save_github_record`). |

Pomocniczo, poza transportem: `verify_pdf_readback_blob()` w
`github_pdf_binary_path.py` weryfikuje pojedynczą odpowiedź
`GET /git/blobs/<sha>` (fixtury / niezależny odczyt) względem manifestu
planu i zwraca receipt `{path, bytes, sha256, git_blob_sha,
receipt_sha256, verified: True}`.

## 5. Jak użyć (od PDF do draft PR + readback)

1. Wytwórz / pobierz PDF (np. `render_pdf` albo demo Zenodo) i jego
   podpisany receipt źródła (`receipt_sha256`, 64-hex).
2. Zbuduj plan (bez sieci, bez kluczy):
   `pdf_artifact_plan(pdf_bytes=..., path="agent-demo/zenodo-21233163.pdf",
   title=..., body=..., operation_id=<32-hex>, issued_at=...,
   base=<GitTreeSnapshot>, base_sha=<commit SHA>, source_sha=...,
   capsule_digest=..., source_reply_sha256=...,
   source_receipt_sha256=..., receipt_sha256=...)`
   albo `zenodo_pdf_plan(...)` dla rekordu 21233163. Konstrukcja
   odrzuca zły nagłówek/stopkę, za duży plik, złą ścieżkę i zły receipt.
3. Właściciel wydaje kwalifikację na dokładny zakres planu
   (`issue_qualification(repository, repository_id,
   branches=("aioa/pdf-",), paths=("agent-demo/",), operations=("ADD",),
   owner_grant_id=..., issued_at=..., expires_at=...)`) i trzyma ją
   w wierszu propozycji (`data['qualification']`).
4. Trasa Core (`_route` / `_decode`) odtwarza plan z
   `plan.payload()` + `pdf_bytes` (base64) + `pdf_receipt_sha256`
   (`_decode` weryfikuje `pdf_artifact == blob.metadata()` i
   `plan.payload() == p`); mint, warrant, dispatch i transport
   sprawdzają tę samą kwalifikację.
5. `execute()` robi `report_blob → tree → commit → branch`, potem
   niezależny readback (`COMMIT_VERIFIED_PR_MISSING`), potem `draft_pr`,
   potem ponowny readback (`COMMIT_AND_DRAFT_PR_VERIFIED`,
   `remote_effect_verified=True`, `pdf_artifact` w wyniku).
6. Wynik weryfikuje się niezależnie: `verify_pdf_readback_blob()`
   na odpowiedzi `GET /git/blobs/<sha>` albo pełnym `readback()`.

## 6. Co wciąż wymaga decyzji właściciela (kwalifikacja LIVE)

* **Kwalifikacja LIVE (bloker B-1):** bez ważnego, właścicielskiego
  rekordu kwalifikacji na zakres `aioa/pdf-` / `agent-demo/` / `ADD`
  żaden prawdziwy COMMIT/PUSH/DRAFT PR z PDF nie jest możliwy — i tak
  ma być. Rekord wydaje wyłącznie właściciel (`issue_qualification`);
  żaden gate, transport ani plan nie wystawia go sobie sam.
* **`propose()` w `github_write.py` nie buduje jeszcze
  `PdfArtifactPlan`** (buduje tylko `RemoteGitPlan` /
  `SelectedGitPlan`): propozycja właściciela dla PDF wymaga albo
  podania gotowego planu przez fabrykę z §5 (ścieżka `_decode` /
  `_route` / `_warrant` / `dispatch` / transport jest już podpięta),
  albo osobnego rozszerzenia `propose()` — to jest jawna luka do
  domknięcia, nie ukryte założenie.
* **Źródło PDF i jego receipt:** receipt źródła (Chromium /
  Zenodo) musi pochodzić z istniejącego, podpisanego flow
  (`spark_report_publication.py`, demo Zenodo); ten moduł nie
  tworzy receiptów ani nie pobiera rekordów Zenodo.
* **Repo docelowe:** domyślnie repo demo; publikacja w repo AIOA
  (`aioa_repository=True`) wymaga kwalifikacji na to repo i instalacji
  GitHub App `6090013`, jak dla V1.
