make — собрать otp (release по умолчанию)

make debug — сборка с -O0 -g

make run — запустить шифрование (можно переопределять параметры: make run IN=plain.txt OUT=cipher.bin X=... A=... C=... M=...)

make test — автотест: создаёт plain.txt, шифрует → расшифровывает → проверяет diff

make clean — удалить артефакты сборки и тестовые файлы