# Транспорты: UDP и raw IP

[← к содержанию](../README.md#документация)

- [Зачем raw IP](#зачем-raw-ip)
- [Как узел выбирает путь](#как-узел-выбирает-путь)
- [Что идёт по проводу](#что-идёт-по-проводу)
- [Файрвол](#файрвол)
  - [conntrack (по умолчанию)](#conntrack-по-умолчанию)
  - [insert: правило ставит dvpn](#insert-правило-ставит-dvpn)
  - [manual: правило ставите вы](#manual-правило-ставите-вы)
  - [Как проверить](#как-проверить)
- [Настройка](#настройка)
- [Диагностика](#диагностика)
- [Ограничения](#ограничения)

Узлы связываются по **UDP**: один сокет на узел, hole punching через NAT, IPv4 и IPv6
([discovery.md](discovery.md)). Если UDP между двумя узлами не проходит, они пробуют **raw IP**: те же
зашифрованные датаграммы прямо в IP-пакетах протокола ESP (50), GRE (47) или любого другого номера
(по умолчанию ещё 253). Только Linux.

## Зачем raw IP

Бывают сети, где UDP (и TCP) к отдельным адресам режут: провайдер, мобильный оператор, ТСПУ. По замерам
между реальными серверами такие фильтры часто разбирают только TCP, UDP и ICMP, а пакеты других протоколов
пропускают. ESP (протокол IPsec) проходил там, где не проходило ничего другого, в том числе через CGNAT
мобильного оператора: операторам нужен IPsec для корпоративных VPN.

Raw IP не прячет DVPN: номер протокола виден, и его можно закрыть одним правилом. Он обходит фильтры UDP, а
не DPI. Содержимое при этом так же зашифровано и замаскировано, как в UDP ([obfuscation.md](obfuscation.md)).

## Как узел выбирает путь

Отдельно для каждого соседа, сам, без настройки:

1. Узел шлёт рукопожатия по UDP: на известный адрес соседа и на все его адреса-кандидаты, IPv6 первым. Где
   UDP работает, на этом всё: raw-сокеты даже не открываются.
2. Если сессии нет уже `probe_after` (8 с), узел открывает raw-сокеты (один раз) и шлёт рукопожатие ещё и по
   всем видам raw IP (`kinds`) на IP тех же адресов. Попытки по UDP и по raw чередуются.
3. Путём становится то, что ответило первым. Все виды уходят одновременно, поэтому при нескольких работающих
   побеждает самый быстрый, а не первый в списке. Так нужно для файрвола: обе стороны шлют один и тот же
   протокол в одно время ([conntrack](#conntrack-по-умолчанию)).
4. Сосед на raw-пути через 15 с и потом раз в `udp_retry` (10 мин) пробуется по UDP снова. Если UDP ответил,
   связь возвращается на UDP: он быстрее и не нужен файрвол.
5. Если умирает уже работающий raw-путь, как и с UDP, через 45 с без ответа связь считается потерянной и
   выбор начинается заново.

Какой путь у соседа сейчас, показывает `dvpn neighbors` (колонка адреса: `203.0.113.5:9000` для UDP,
`esp 203.0.113.5` для raw) и API (`transport`).

Пока путь не найден, трафик идёт через ретрансляторы, если они есть ([mesh.md](mesh.md)).

## Что идёт по проводу

IP-заголовок собирает ядро, после него:

| Вид | Перед датаграммой | IPv4: IP + обрамление + датаграмма до 1452 |
|---|---|---|
| `esp` (50) | SPI (4 байта) и номер (4 байта) | 20 + 8 + 1452 = 1480 |
| `gre` (47) | 4 нулевых байта (тип 0x0000) | 20 + 4 + 1452 = 1476 |
| `raw:N` | ничего | 20 + 1452 = 1472 |

В IPv6 на 20 байт больше, ESP ровно 1500. MTU туннеля менять не нужно.

- **ESP** выглядит как поток IPsec: SPI случайный на каждого соседа, номер растёт с 1. Настоящего IPsec нет,
  шифрует Noise. Ни SPI, ни номер не проверяются, защита от повторов своя.
- **GRE** с типом 0, а не 0x0800 (IPv4): GRE, который говорит «внутри IPv4», а несёт шифротекст, на части
  путей отбрасывается.
- Своего заголовка у DVPN нет: на проводе нет ничего постоянного, кроме того, что требует сам протокол.
  Свои пакеты узел отличает от чужих расшифровкой.

Портов у raw IP нет, поэтому каждый raw-сокет хоста получает копию **каждого** пакета своего протокола. Чужие
(IPsec, GRE-туннели самого хоста) узел молча отбрасывает и считает в `raw_foreign` ([диагностика](#диагностика)).
GRE-туннели хоста до узла вообще не доходят: на сокете фильтр «только нулевой заголовок». Если на хосте работает
IPsec ядра (strongSwan, libreswan), модуль esp4 тоже видит пакеты DVPN, не находит для них SA и увеличивает свои
счётчики ошибок. На сам IPsec это не влияет.

## Файрвол

Raw-пакеты проходят netfilter (хук input) раньше сокета, поэтому файрвол хоста с `policy drop` их отбросит,
если ничего не сделать. Есть три режима, `[transport.raw] firewall`.

Важно: правило `accept` в **своей** таблице nftables не помогает. Каждая базовая цепочка на хуке решает сама:
пакет, принятый в одной таблице, всё равно отбросит `drop` в другой. Поэтому разрешение нужно в той цепочке,
где стоит запрет: в вашей.

### conntrack (по умолчанию)

Узел файрвол не трогает. Работает, если в файрволе есть обычное правило для ответов:

```
ct state established,related accept
```

Так устроено почти везде (firewalld, ufw, типичные nftables-конфиги). Обе стороны пробуют raw IP одновременно,
исходящий пакет ESP или GRE создаёт запись conntrack по паре адресов (у протоколов без портов она «generic»),
встречные пакеты соседа проходят как её ответы. Это проверено в тесте `tests/netns-raw.sh`: у обоих узлов
`policy drop`, пути открываются.

Не сработает, если:
- в файрволе нет правила для `established`;
- соседи начинают пробу в разное время дольше, чем живёт запись conntrack без ответа. Для ESP и 253 это
  `net.netfilter.nf_conntrack_generic_timeout` (600 с), у GRE свой модуль conntrack: 30 с без ответа
  (`nf_conntrack_gre_timeout`). Пробы идут каждые пару секунд с обеих сторон, обычно хватает с запасом;
- conntrack выключен (`notrack`) для этого трафика.

Если проба по raw 30 с остаётся без ответа, узел один раз на соседа пишет в лог готовое правило:

```
Raw IP | no answer from b over raw IP at 203.0.113.5. If a firewall here drops it, allow it
(or [transport.raw] firewall = "insert"): nft insert rule inet filter input ip saddr 203.0.113.5 meta l4proto { 47, 50, 253 } accept
```

Это подсказка, а не диагноз: ответа нет и тогда, когда файрвол ни при чём, а raw IP режет сеть. То же может
понадобиться на стороне соседа.

### insert: правило ставит dvpn

```toml
[transport.raw]
firewall = "insert"
firewall_chain = "inet filter input"   # семья (inet, ip или ip6), таблица, цепочка
```

Когда raw-сокеты открываются, узел вставляет **в начало указанной цепочки** правило и рядом, в той же таблице,
набор адресов соседей:

```
ip saddr @dvpn_raw4 meta l4proto { 47, 50, 253 } accept comment "dvpn-raw"
ip6 saddr @dvpn_raw6 meta l4proto { 47, 50, 253 } accept comment "dvpn-raw"
```

- В набор попадают адреса, на которые узел пробует raw IP. Пакеты других адресов правило не пропускает.
- В таблице семьи `ip` ставится только правило IPv4, в `ip6` только IPv6, в `inet` оба.
- При выходе узла правила и наборы удаляются. Если узел упал, оставшееся удаляется при следующем запуске (правила
  находятся по комментарию `dvpn-raw`). Не ставьте этот комментарий своим правилам.
- Таблица и цепочка должны существовать. Если nft нет или вставить не вышло, в лог идёт предупреждение, и узел
  работает как в режиме `conntrack`.
- Узнать свою цепочку: `nft list ruleset`, ищите `type filter hook input`. У firewalld это обычно
  `inet firewalld filter_INPUT`, но firewalld перезаписывает свои таблицы при перезагрузке правил; для него
  надёжнее `manual` (ниже).

### manual: правило ставите вы

```toml
[transport.raw]
firewall = "manual"
```

Узел файрвол не трогает, подсказка в логе остаётся. Нужно пропустить протоколы из `kinds` (по умолчанию 50, 47,
253) **от адресов соседей**, лучше только от них. Ниже варианты, правило ставится до запрещающих.

**nftables**, в вашу цепочку input (здесь `inet filter input`):

```sh
# только от известных соседей
nft add set inet filter dvpn_peers '{ type ipv4_addr; }'
nft add element inet filter dvpn_peers '{ 203.0.113.5, 198.51.100.7 }'
nft insert rule inet filter input ip saddr @dvpn_peers meta l4proto '{ esp, gre, 253 }' accept
# IPv6
nft add set inet filter dvpn_peers6 '{ type ipv6_addr; }'
nft add element inet filter dvpn_peers6 '{ 2001:db8::5 }'
nft insert rule inet filter input ip6 saddr @dvpn_peers6 meta l4proto '{ esp, gre, 253 }' accept

# или от всех (проще, но открывает протоколы для всего интернета)
nft insert rule inet filter input meta l4proto '{ esp, gre, 253 }' accept
```

Чтобы правило пережило перезагрузку, добавьте его в `/etc/nftables.conf`:

```
table inet filter {
    set dvpn_peers { type ipv4_addr; elements = { 203.0.113.5, 198.51.100.7 } }
    chain input {
        type filter hook input priority filter; policy drop;
        ip saddr @dvpn_peers meta l4proto { esp, gre, 253 } accept
        ct state established,related accept
        ...
    }
}
```

**iptables** (и iptables-nft):

```sh
for p in esp gre 253; do
    iptables  -I INPUT -s 203.0.113.5 -p $p -j ACCEPT
    ip6tables -I INPUT -s 2001:db8::5 -p $p -j ACCEPT
done
```

Сохранить: `iptables-save > /etc/iptables/rules.v4` (Debian/Ubuntu, пакет `iptables-persistent`).

**firewalld:**

```sh
firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="203.0.113.5" protocol value="esp" accept'
firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="203.0.113.5" protocol value="gre" accept'
firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="203.0.113.5" protocol value="253" accept'
firewall-cmd --reload
```

**ufw:** в `/etc/ufw/before.rules` перед `COMMIT` в таблице `*filter`:

```
-A ufw-before-input -s 203.0.113.5 -p esp -j ACCEPT
-A ufw-before-input -s 203.0.113.5 -p gre -j ACCEPT
-A ufw-before-input -s 203.0.113.5 -p 253 -j ACCEPT
```

затем `ufw reload`.

**Файрвол провайдера** (панель хостера, security groups): там тоже должны быть разрешены эти протоколы, обычно
он умеет только TCP/UDP/ICMP или «все протоколы» — тогда нужно «все» от адресов соседей.

Если вы меняли `kinds`, разрешайте свои номера протоколов.

### Как проверить

```sh
# счётчики: прибавляются ли пакеты на правиле
nft list chain inet filter input            # у правила с counter видно packets / bytes
nft insert rule inet filter input meta l4proto esp counter   # временный счётчик до всех правил

# доходят ли пакеты до машины вообще (до файрвола)
tcpdump -ni eth0 'ip proto 50 or ip proto 47 or ip proto 253'

# путь пакета через правила
nft add table inet trace
nft add chain inet trace pre '{ type filter hook prerouting priority -350; }'
nft add rule inet trace pre meta l4proto esp meta nftrace set 1
nft monitor trace
nft delete table inet trace                 # убрать после проверки
```

Пакеты видны в tcpdump, а соседа нет: режет файрвол (смотрите trace). Не видны: режет сеть до машины или
файрвол провайдера, этот вид raw IP по этому пути не работает.

## Настройка

```toml
[transport.raw]
enabled = true                     # false: только UDP
kinds = ["esp", "gre", "raw:253"]  # какие виды пробовать; esp:N, gre:N, raw:N — свой номер протокола
probe_after = 8                    # секунд без сессии по UDP до пробы raw IP
udp_retry = 600                    # как часто сосед на raw-пути пробуется по UDP снова (не меньше 10)
firewall = "conntrack"             # conntrack, insert или manual (см. выше)
firewall_chain = "inet filter input"   # для insert
```

Секция необязательна, значения выше действуют по умолчанию. Raw IP имеет смысл включать на обеих сторонах: путь
открывается, только если отвечает и сосед.

Права: узлу нужен `CAP_NET_RAW` (у root есть). Без него raw-сокеты не открываются, в лог одно предупреждение, всё
остальное работает по UDP. Для службы не от root: `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW`
([install.md](install.md#что-нужно-в-системе)).

## Диагностика

- `dvpn status`: строка `raw IP`: `off`, `on, not needed so far` (raw-сокеты не открывались) или
  `on, sockets open: esp, gre, raw:253`.
- `dvpn neighbors`: путь к каждому соседу, `esp 203.0.113.5` и т.п.
- `dvpn metrics`: `raw_foreign` — пакеты на raw-сокетах, которые не наши (IPsec хоста и т.п.), это не ошибка.
- Лог:
  - `Raw IP | sockets open: esp, gre, raw:253` — сокеты открыты, первому соседу понадобился raw IP;
  - `Raw IP | cannot open raw sockets (needs CAP_NET_RAW)` — нет прав;
  - `Link | peer b at new endpoint esp 203.0.113.5` — связь перешла на ESP (и обратно: `at new endpoint 203.0.113.5:9000`);
  - `Raw IP | no answer from b over raw IP ...` — подсказка про файрвол ([conntrack](#conntrack-по-умолчанию));
  - `Raw IP | firewall: accepting protocols ...` / `cannot insert into ...` — режим `insert`.

## Ограничения

- **Только Linux.** На Android обычному приложению raw-сокеты недоступны, на Windows нужен отдельный драйвер.
  Такие узлы остаются на UDP и на ретрансляторах.
- **Сервер обнаружения** пока работает только по UDP. Если UDP до него не проходит, используйте IPv6, другой
  сервер или статических соседей ([discovery.md](discovery.md)).
- **NAT.** Портов нет, поэтому два узла за одним NAT, которым нужен raw IP к одному и тому же адресу, скорее
  всего, не различимы: у одного из них путь не откроется, он останется на ретрансляторе.
- **Скорость.** Пакеты идут по одному на системный вызов, без GSO/GRO. В тесте на одной машине ESP дал ~750-800
  Мбит/с против ~900 у UDP.
- **CPU.** Raw-сокет ESP получает копии всего ESP хоста. На хосте с большим IPsec-трафиком это заметно; там
  уберите `esp` из `kinds` или отключите raw IP.
