# Native #69 — odbiór przyszłej ścieżki

| Warunek | Wynik | Dowód |
| --- | --- | --- |
| Awaria po fizycznej publikacji, restart SQLite, UNKNOWN, HELD, rezerwacja, brak replay | PASS w zakresie fixture | `test_native_git_cold_controller`, także z samego archiwum źródeł AIOA |
| STOP, wygaśnięcie warrantu, utrata ACK, drift, obcy wykonawca i równoczesny odczyt | PASS w zakresie fixture | `test_native_git_publication_boundary`, `test_nz25_intent_cold_read` |
| Pochodzenie przy identycznym refie | PASS w zakresie fixture | `test_native69_witness_fixture` publikuje realny ref przez deskryptor z procesu brokera. Wiąże oryginalny inode, wykonuje trwały zapis podpisanego świadectwa i weryfikuje odczyt bez ACK. Przy awarii przed świadectwem, obcym wykonawcy i historycznym refie wynik weryfikacji pozostaje ujemny. Obcy klucz i zmienione wiązania są odrzucane. |
| Pełne Native, izolacja i zaufana tożsamość przyszłego wykonawcy | UNKNOWN, `BLOCKED_HOST / BLOCKED_SECURITY_REVIEW` | Bieżący broker publikuje w procesie Core. Proces Git ma dostęp tylko do odczytu. Brak kwalifikowanego klucza wykonawcy, rejestracji, trwałego magazynu i chronionego protokołu przekazania jednej próby. |

Prototyp fixture używa syntetycznej rejestracji klucza, tego samego UID i przykładowych digestów powiązań. Produkcyjne świadectwo musi pochodzić od uprawnionego wykonawcy CAS kontrolującego otwarty deskryptor lub od niezależnego zaufanego obserwatora kernela. Musi wiązać wyzwanie, START, intent, zużyty warrant, rezerwację, tożsamość fizycznego repozytorium, oryginalny inode i wynik synchronizacji. Zapis create-only z fsync pliku i katalogu poprzedza ACK. Sam podpis procesu Core po obserwacji docelowego refu nie wystarcza.

Wariant odrębnego UID wymaga odebranej ścieżki przekazania deskryptora i niezależnego odczytu, ponieważ obecna ścieżka sprawdza zgodność UID katalogu i plików z procesem. Weryfikator przyjmuje wyłącznie zarejestrowaną tożsamość oraz dokładne powiązania już zapisanego START. Rozlicza istniejący intent najwyżej raz. Brak świadectwa w oknie po CAS i przed utrwaleniem zachowuje UNKNOWN i HELD bez ponownego CAS.

Na zakwalifikowanym hoście uruchomić pełny test producenta i konsumenta z [manifestu](NATIVE_HOST_QUALIFICATION.md), wykorzystując nowe tymczasowe repo, osobny zaufany klucz, broker z kontrolą deskryptora, rejestrowany nonce i odczyt świadectwa z nowego procesu. Wymagać odtworzenia wszystkich pięciu scenariuszy i odmów przy podstawieniu klucza oraz domeny, wykazania niezmienności rezerwacji w przypadkach ujemnych i jednorazowego rozliczenia w przypadku utraty ACK po świadectwie. Dopiero taki wynik kwalifikuje `NATIVE_FORWARD_PATH_VERIFIED`.

Stan bieżący to `BLOCKED_HOST / BLOCKED_SECURITY_REVIEW`. [Wyjątek historyczny](NATIVE69_HISTORICAL_EXCEPTION.md)

## Odbiór ograniczonego zakresu po #63

Uchwyt po rozpoczęciu operacji mógł dotrzeć do uzgadniania również wtedy, gdy broker nigdy nie zwrócił potwierdzenia CAS. Wcześniejszy zapis próby i zgodny ref nie rozstrzygają, czy efekt wykonał ten sam proces. Kandydat wymaga pozytywnego zwrotu przypiętej operacji brokera, zapisanego tylko pod pierwotnym uchwytem i planem. Gdy wrócił broker, ale zginął nowszy ACK, dopuszczalny odczyt w tej samej instancji nadal wymaga obecnych powiązań i kontroli refu. Brak zwrotu, zmieniony uchwyt lub podmienione wiązanie kończą się przed odczytem uzgadniającym. Znacznik jest lokalny dla procesu i nie przyznaje zgody na nowy CAS. Nie stanowi trwałego niezależnego dowodu historycznego.

Core sprawdza już nieaktualną epokę przed wejściem do weryfikatora i zachowuje ponowną kontrolę przy zapisie rozliczenia. Regresja rozdziela te dwa przypadki, zachowując UNKNOWN bez odtworzenia skutku.

Właściciel ograniczył wymóg recenzji Natalii w zakresie dopuszczonym przez ochronę repozytorium. Trzech niezależnych agentów sprawdziło ACK Native, epoki i autoryzację oraz CI i pochodzenie. Scalone zabezpieczenie obejmuje uzgadnianie w tej samej instancji. Pełna ścieżka pozostaje `BLOCKED_HOST / BLOCKED_SECURITY_REVIEW`, a historia `UNKNOWN / HELD` z zakazem replay. [Zakres recenzji i wyłączenia](https://github.com/luciferprosun/AIOA-spArkHAT/pull/63)

## Kwarantanna i punkt wznowienia

`PRODUCTION_NATIVE = DISABLED` · `HISTORICAL_NATIVE69 = UNKNOWN / HELD` · `S1 = NOT_QUALIFIED` · `S2 = NOT_QUALIFIED` · `NO REPLAY`.

Core odmawia przygotowania efektu Git na domyślnej kompozycji bez portu kwalifikacyjnego. Plik kompozycji, żądanie klienta i odczyt po restarcie nie dostarczają takiego portu. Nadal obowiązują bramki Core dla oddzielnych ścieżek odczytu, propozycji i fixture. Historyczne intenty, rezerwacje i dowody są objęte [wyjątkiem historycznym](NATIVE69_HISTORICAL_EXCEPTION.md).

| Zakres | Przypięte źródło | Bramka wznowienia |
| --- | --- | --- |
| S1 | [PR #84](https://github.com/luciferprosun/AIOA-spArkHAT/pull/84) `436070d39893e20a1e3462aca9bff5de4c8b7d23` | Niezależny receipt dla Noble, aktywne `seat0`, odrębne UID Core, brokera i weryfikatora. Zmierzyć publikację i rozliczenie przed i po STOP, po utracie ACK oraz po zimnym odczycie. Potwierdzić brak ponowienia. |
| S2 | [PR #86](https://github.com/luciferprosun/AIOA-spArkHAT/pull/86) `7e5a3ef0858b0c5238a696d1a2051a6503a0c590` | Osobna VM i niezależnie dopuszczony trwały wolumin oraz fencing poza domeną rollbacku. Kwalifikacja C1–C4, w tym C3 i C4a/C4b przy realnej utracie zasilania i sukcesji. |
| Integracja Cloud | `0e15a03098cb14b2fbe2f7222be5f27b80d644cb` · drzewo `d8c8ddebf7bc7dcec2ea32266b8dc09337e931b5` | `TRANSFER_PENDING`. Oryginalny kit SHA-256 `0426027fab97706d15f889cc5eec64dd6a5dbd878f9e32fbb5b3f5c01e317a32`. Zweryfikować pakiet i uzgodnić ustalenia Cloud o STOP, egress i trwałości przed ponownym odbiorem zamrożonego zakresu. |
