# ====== Настройки по умолчанию ======
CXX       ?= g++
SRC       ?= main.cpp
BIN       ?= otp

# Режим сборки: release или debug (меняется через: make MODE=debug)
MODE      ?= release

# Общие флаги
STD       ?= -std=c++20
WARN      ?= -Wall -Wextra -Wpedantic
THREAD    ?= -pthread

# По заданию используем POSIX API (mmap, pthread), так что собираем под Linux/WSL.
# В Windows-MinGW это не соберётся из-за <sys/mman.h>.

ifeq ($(MODE),debug)
  CXXFLAGS ?= $(STD) $(WARN) $(THREAD) -O0 -g
else
  CXXFLAGS ?= $(STD) $(WARN) $(THREAD) -O2
endif

LDFLAGS   ?= $(THREAD)

# Параметры по умолчанию для запуска (можно переопределять: make run IN=... OUT=... ...)
IN   ?= plain.txt
OUT  ?= cipher.bin
X    ?= 4212
A    ?= 84589
C    ?= 45989
M    ?= 217728

# ====== Цели ======
.PHONY: all clean debug release run test help

all: $(BIN)

$(BIN): $(SRC)
	$(CXX) $(CXXFLAGS) $< -o $@ $(LDFLAGS)

debug:
	@$(MAKE) MODE=debug

release:
	@$(MAKE) MODE=release

clean:
	$(RM) -f $(BIN) *.o *.obj *.exe *.out *.bin restored.* cipher.* big*

help:
	@echo "make            # собрать ($(MODE))"
	@echo "make debug      # собрать в отладочном режиме"
	@echo "make release    # собрать в release"
	@echo "make run        # запустить шифрование c параметрами ЛКГ (см. переменные IN/OUT/X/A/C/M)"
	@echo "make test       # мини-автотест (encrypt->decrypt->diff)"
	@echo "vars: BIN, SRC, MODE, IN, OUT, X, A, C, M"

# ====== Удобные цели ======

# Быстрый прогон шифрования с параметрами ЛКГ.
run: $(BIN)
	@echo "[run] encrypt: $(IN) -> $(OUT)"
	./$(BIN) -i $(IN) -o $(OUT) -x $(X) -a $(A) -c $(C) -m $(M)

# Автотест: создаём plain.txt, шифруем, расшифровываем теми же параметрами и сравниваем.
test: $(BIN)
	@echo "Hello, this is a test of OTP encryption!" > plain.txt
	@echo "[test] encrypt plain.txt -> cipher.bin"
	./$(BIN) -i plain.txt -o cipher.bin -x $(X) -a $(A) -c $(C) -m $(M)
	@echo "[test] decrypt cipher.bin -> restored.txt"
	./$(BIN) -i cipher.bin -o restored.txt -x $(X) -a $(A) -c $(C) -m $(M)
	@echo "[test] diff plain.txt vs restored.txt"
	@diff plain.txt restored.txt && echo "[OK] files are identical" || (echo "[FAIL] files differ" && exit 1)
