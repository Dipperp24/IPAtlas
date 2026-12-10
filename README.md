# IPAtlas

Консольная проверка внешнего или указанного IPv4/IPv6. В одном отчёте видны источники жалоб, тип сети, BGP-префикс, объявляющая его автономная система и результат проверки права на анонс по RPKI. Написан с нуля по мотивам [cii](https://github.com/arngory/cii) и [IPQuality](https://github.com/Dipperp24/IPQuality).

## Запуск

Нужен Python 3.10 или новее. Из каталога проекта:

```bash
python3 -m ipatlas                       # текущий внешний адрес
python3 -m ipatlas -6                    # внешний IPv6 (-4 для IPv4)
python3 -m ipatlas 1.1.1.1
python3 -m ipatlas 2606:4700:4700::1111 --json
python3 -m ipatlas 1.1.1.1 --offline     # по ранее загруженным спискам
```

В Windows вместо `python3` можно использовать `py -3`. Все зависимости входят в стандартную библиотеку.

## Запуск на сервере из приватного GitHub

На сервере с Bash, curl и Python 3.10+ вставьте блок целиком. Подойдёт fine-grained personal access token с доступом к репозиторию IPAtlas и правом Contents на чтение. Ввод токена скрыт.

```bash
(
  set -e
  app=$(mktemp)
  trap 'rm -f -- "$app"' EXIT
  read -rsp 'GitHub token: ' token </dev/tty
  echo
  printf 'Authorization: Bearer %s\n' "$token" |
    curl -fsS -H @- -H 'Accept: application/vnd.github.raw+json' \
      'https://api.github.com/repos/Dipperp24/IPAtlas/contents/ipatlas.pyz?ref=main' -o "$app"
  unset token
  python3 "$app"
)
```

Аргументы CLI можно добавить после `python3 "$app"`. При изменении исходников обновите архив командой `python3 tools/build_zipapp.py`.

## Что означают результаты

| Источник | Что показывает |
|---|---|
| [RIPE RIS](https://stat.ripe.net/docs/data-api/api-endpoints/network-info.html) и [RIPE RPKI](https://stat.ripe.net/docs/data-api/api-endpoints/rpki-validation.html) | Видимый в BGP префикс и все объявляющие его AS. Для каждой пары префикс/AS отдельная проверка. `valid` означает, что анонс разрешён ROA, `unknown` — что покрывающая ROA неизвестна. |
| [IPQuery](https://ipquery.io/) | Оценка страны и оператора, признаки VPN, прокси, Tor, дата-центра и мобильной сети по базе провайдера. |
| [Cloudflare](https://www.cloudflare.com/cdn-cgi/trace) | В режиме текущего адреса показывает узел CDN, страну выхода и совпал ли адрес с наблюдением ipify. У двух сервисов могут различаться маршрут, прокси и семейство IP. |
| [Spamhaus DROP](https://www.spamhaus.org/drop/) | Совпадение по диапазону с идентификатором записи SBL. IPv4 и IPv6 проверяются по разным спискам. Данные © The Spamhaus Project, [условия использования](https://www.spamhaus.org/drop/terms/). |
| [Proofpoint Emerging Threats](https://rules.emergingthreats.net/blockrules/compromised-ips.txt) | Точное совпадение IPv4 со списком скомпрометированных узлов. |
| [Google Crawlers](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests) | Принадлежность официальному диапазону обычных поисковых роботов Google. |
| [AbuseIPDB](https://docs.abuseipdb.com/#check-endpoint) | Жалобы за 90 дней и собственная оценка уверенности AbuseIPDB. Включается при наличии переменной окружения `ABUSEIPDB_KEY`. |
| [VirusTotal](https://docs.virustotal.com/reference/ip-info) | Число движков в каждой категории последнего анализа. Включается сочетанием `--virustotal` и переменной `VIRUSTOTAL_KEY`. VirusTotal предупреждает, что запрошенный адрес попадает в его набор данных. |

**Сигнал** означает совпадение в конкретной базе или жалобу. Их число в сводке — количество сработавших источников. У нескольких источников могут быть общие данные. **Без совпадений** относится только к указанному списку и периоду. **Нет данных** появляется при таймауте, ошибке API, лимите или непонятном формате ответа. **Пропуск** указывает на отключённую или неприменимую проверку. Страна GeoIP, хостинг и метки VPN выводятся как справочные сведения.

## Сетевые обращения и кэш

При автоопределении ipify видит адрес исходящего соединения. Явно переданный IP отключает обращения к ipify и Cloudflare. RIPEstat и IPQuery получают проверяемый адрес, AbuseIPDB и VirusTotal получают его при включении соответствующих проверок.

Списки Spamhaus, Emerging Threats и Google скачиваются целиком с серверов издателей и сверяются локально. Копии сохраняются на сутки в `$XDG_CACHE_HOME/ipatlas` или `~/.cache/ipatlas`. Режим `--offline` работает с явным IP и показывает отсутствие данных, если копии нет или ей больше суток. Дата загрузки и доступные метки издателя есть в JSON. Ключи передаются заголовками только соответствующим API.

Коды завершения: `0` — ответил хотя бы один источник (включая справочные), `1` — никто не ответил, `2` — неверные аргументы или сбой автоопределения. Для автоматической обработки используйте поля `summary` и `checks` в JSON. Ошибки отдельных источников сохраняются в отчёте.

Тесты запускаются командой `python3 -m unittest discover -s tests -v`.
