# NewZapret

[**Скачать для Windows x64**](https://github.com/nnaxim/NewZapret/releases/latest/download/NewZapret-Windows-x64.zip) · [Все версии](https://github.com/nnaxim/NewZapret/releases) · [Раздача Wi-Fi на телефон и телевизор](HOTSPOT.md)

NewZapret помогает открыть YouTube, Discord и сайты из [sites.txt](sites.txt). Работает на Windows 10 и 11. Собственный сервер не нужен. Внешний IP не меняется.

## Быстрый старт

Скачайте `NewZapret-Windows-x64.zip` и распакуйте всю папку. Для первого запуска откройте **NewZapret.exe**, подтвердите запрос Windows и оставьте окно открытым

Выберите один режим. Если служба уже работает, открывать обычную версию не нужно. Если вы обновляетесь с 0.4.0, запустите **новый установщик службы**. Замена файлов в папке сама по себе не обновляет установленную службу

## Как добавить сайт

Откройте `sites.txt` в Блокноте. В конец раздела `[sites]` добавьте домен, например `example.org`. Каждое имя пишите с новой строки, без `https://`, звёздочек и пути. Поддомены учитываются автоматически. Строки с `#` служат комментариями.

Раздел `[video]` предназначен для видеосерверов, `[discord]` — для Discord. Оставьте хотя бы один домен в каждом разделе. Сохраните файл в UTF-8 рядом с EXE. Проверить его можно без прав администратора

```powershell
.\NewZapret.exe --check-list
```

Перезапустите обычную версию или повторно откройте установщик службы из этой папки. Установщик сохраняет копию списка, поэтому после перезагрузки исходная папка ему не нужна. Если `sites.txt` отсутствует при запуске или установке, используется встроенный список.

## YouTube на телефоне и ТВ

В список входят домены приложений, авторизации, обложек и видеопотоков. Чтобы устройство использовало NewZapret на ПК, подключите его к [мобильному хот-споту компьютера](HOTSPOT.md).

Официальные приложения [Android](https://play.google.com/store/apps/details?id=com.google.android.youtube) [iPhone и iPad](https://apps.apple.com/app/youtube/id544007664) [Android TV](https://play.google.com/store/apps/details?id=com.google.android.youtube.tv) [Smart TV и игровые консоли](https://support.google.com/youtube/answer/16432961?hl=ru)

## Сборка и выпуск

Нужны Windows x64, Python 3, Go 1.26.3 или новее и Zig 0.14.1. Из корня репозитория выполните

```powershell
python source/service/build_service.py C:\zig\zig.exe
Copy-Item source/build/NewZapret*.exe .
```

Три программы из корня репозитория входят в релиз. Перед выпуском проверьте изменения и добавьте обновлённые EXE в коммит вместе с исходниками. Обычный пуш в `main` релиз не создаёт. После коммита отправьте новый тег, например

```powershell
git push origin main
git tag v0.5.0
git push origin v0.5.0
```

[GitHub Actions](https://github.com/nnaxim/NewZapret/actions) проверяет ZIP и публикует его в Releases. Для каждой следующей версии используйте новый тег.

## Компоненты

В основе проекта - [zapret2](https://github.com/bol-van/zapret2/tree/v1.0.7), сборка и списки [Flowseal](https://github.com/Flowseal/zapret-discord-youtube), [WinDivert](https://github.com/basil00/WinDivert/tree/v2.2.2), [Cygwin](https://cygwin.com/licensing.html) и [LuaJIT](https://luajit.org/). Для раздачи используются [Wintun](https://www.wintun.net/) и [gVisor](https://github.com/google/gvisor). [Исходники Cygwin](https://cygwin.com/git.html) · [Лицензии и авторы](LICENSE)
