# Как повторить проверку Cedar

Протокол и границы выводов описаны в [PLAN.md](PLAN.md). Нужны чистая рабочая копия Guanxi на `a97dc96a481af8bc53cbe2e4b9d67599705f9e01`, macOS на Apple Silicon, Python 3.11+ и Rust 1.100.1 с rustfmt и Clippy. Входные правила и схемы берутся из проекта на этой ревизии. Новых зависимостей нет. Результаты держать вне рабочей копии. Команды для повторной сборки используют новый локальный каталог `target` в чистой рабочей копии и стандартные настройки release. На общей машине выполнять последовательно в согласованном окне без одновременных сборок.

Из корня этой рабочей копии задайте `probe` равным пути к каталогу с данным файлом.

```sh
set -eu
: "${probe:?Set probe to an absolute path outside the checkout}"
test "$(git rev-parse HEAD)" = a97dc96a481af8bc53cbe2e4b9d67599705f9e01
test -z "$(git status --porcelain --untracked-files=all)"
git apply --check "$probe/cedar-est-probe.patch"
git apply "$probe/cedar-est-probe.patch"
export CARGO_BUILD_JOBS=4
cargo fmt --all -- --check
cargo test --locked --release -p guanxid --example cedar_est_probe
cargo clippy --locked --release -p guanxid --example cedar_est_probe -- -D warnings
cargo build --locked --release -p guanxid --example cedar_est_probe
out=$(mktemp -d)
python3 -B "$probe/measure.py" "$out/raw"
python3 -B "$probe/verify.py" "$out/raw" "$out/summary.json" --checkout .
python3 -B "$probe/test_verify.py" "$out/raw"
printf '%s\n' "$out"
```

Воспроизводится только эксперимент. Основной стенд, приложение и нормативы не меняются. Запуск завершается при ошибке сопоставления двух наборов или решений. Вне окна измерения отдельно проверяются ошибки на трёх синтетических примерах. Они не входят в процентили. Успешный код возврата проверяет полноту и согласованность. Превышение порога фиксируется в `meets_limits` каждого плеча. Это самостоятельная проверка данных, она не заменяет штатный `verify --enforce-slo`.

Для независимого пересчёта сохранённых измерений из каталога с этим файлом достаточно Python 3.11+.

```sh
set -eu
out=$(mktemp -d)
python3 -B verify.py raw "$out/recomputed.json"
cmp summary.json "$out/recomputed.json"
python3 -B test_verify.py raw
```

Без `--checkout` проверяются манифест, сценарий запуска, план и контрольные суммы сырых пар. Для сверки исходного кода, генератора, Cargo.lock и исполняемого файла используйте `--checkout` с адресом исходной сборки. Другой путь сборки может изменить хеш бинарного файла.

В файлах пар сырые времена в наносекундах находятся в `A.ns` и `B.ns`. Для отсчёта с нуля запрос i соответствует `probes[i % len(probes)]`. Прогрев начинается с первого запроса, затем измеряемая последовательность вновь начинается с первого. Отчёт Rust содержит проверенную для каждого вызова общую сигнатуру каждого типа запроса. Для повторной независимой проверки ответов самого Cedar нужно запустить Rust-программу. В `summary.json` сохраняются статистики по позициям запросов внутри каждого повтора, включая два разных исхода POST у `standard_16`. CPU измерен для всего цикла каждого плеча после прогрева. Пиковая RSS относится к процессу с начала его работы, поэтому по ней нельзя выделить стоимость одной копии набора.
