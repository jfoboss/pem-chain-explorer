# Публикация PEM Chain Explorer в JetBrains Marketplace

Документ описывает первую публикацию плагина и настройку последующих обновлений через Gradle и GitHub Actions.

> **GitHub Release и JetBrains Marketplace — два разных канала распространения.** Текущий workflow `Build, test and release` запускает тесты, собирает ZIP, публикует GitHub Release и обновляет `updatePlugins.xml`. Он **не отправляет** плагин в JetBrains Marketplace.

## 1. Что уже подготовлено

В проекте уже есть:

- уникальное название `PEM Chain Explorer` на латинице;
- основное описание на английском языке в `src/main/resources/META-INF/plugin.xml`;
- собственные иконки `pluginIcon.svg` и `pluginIcon_dark.svg` размером 40 × 40 px;
- лицензия [Apache License 2.0](LICENSE);
- публичный [репозиторий исходного кода](https://github.com/jfoboss/pem-chain-explorer);
- совместимость с IntelliJ IDEA 2026.1+ (`since-build="261"`);
- автоматические тесты, сборка ZIP, SHA-256 и SemVer-версии в GitHub Actions.

Перед первой загрузкой остаётся подготовить метаданные разработчика, change notes, подпись дистрибутива и материалы карточки Marketplace.

## 2. Подготовка перед первой публикацией

### 2.1. Проверьте требования к карточке

По правилам JetBrains Marketplace:

- название должно быть уникальным, на латинице, не длиннее 30 символов и без слов `Plugin`, `IntelliJ`, `JetBrains`;
- основное описание должно быть на английском языке; локализованный текст можно добавить после него;
- email и сайт разработчика должны быть действующими;
- change notes должны содержать только сведения о соответствующем выпуске, без шаблонных заглушек;
- все внешние ссылки должны открываться и относиться к плагину или его автору;
- для open-source плагина необходимо указать ссылку на исходный код;
- при каждой загрузке новой версии необходимо проверять бинарную совместимость через Plugin Verifier.

Полные правила: [JetBrains Marketplace Approval Guidelines](https://plugins.jetbrains.com/docs/marketplace/jetbrains-marketplace-approval-guidelines.html).

### 2.2. Заполните разработчика и change notes

В `src/main/resources/META-INF/plugin.xml` замените текущий короткий тег `<vendor>` на вариант с рабочими контактами. Адрес ниже — только пример, email необходимо заменить:

```xml
<vendor email="maintainer@example.com"
        url="https://github.com/jfoboss">jfoboss</vendor>
```

Добавьте актуальные change notes после описания. Пример для выпуска с новой иконкой:

```xml
<change-notes><![CDATA[
    <ul>
        <li>Added light and dark Marketplace icons.</li>
        <li>Improved PEM certificate chain inspection.</li>
    </ul>
]]></change-notes>
```

Не копируйте второй пункт в релиз, если соответствующего изменения в нём нет. Для каждого следующего выпуска заменяйте change notes на его реальные изменения.

### 2.3. Подготовьте материалы страницы

После загрузки в административной панели плагина добавьте:

- несколько скриншотов основных сценариев: открытие PEM, дерево цепочки, результат проверки подписи;
- при необходимости — короткое демонстрационное видео;
- только релевантные теги из предложенных Marketplace.

JetBrains рекомендует скриншоты не меньше 1200 × 760 px. На них не должно быть приватных ключей, коммерческих PEM-bundle, реальных внутренних доменов, серийных номеров или других конфиденциальных данных. Для демонстрации используйте синтетические сертификаты.

Рекомендации: [Best practices for listing your plugin](https://plugins.jetbrains.com/docs/marketplace/best-practices-for-listing.html).

## 3. Подпишите дистрибутив

JetBrains требует подписать плагин перед публикацией. Подпись подтверждает, что ZIP не был изменён в процессе доставки; Marketplace дополнительно подписывает его своим ключом.

### 3.1. Создайте ключи один раз

Выполняйте эти команды локально, вне каталога репозитория. Не отправляйте полученные файлы в Git.

```bash
umask 077
mkdir -p "$HOME/.pem-chain-explorer-signing"
cd "$HOME/.pem-chain-explorer-signing"

openssl genpkey \
  -aes-256-cbc \
  -algorithm RSA \
  -out private_encrypted.pem \
  -pkeyopt rsa_keygen_bits:4096

openssl rsa \
  -in private_encrypted.pem \
  -out private.pem

openssl req \
  -key private.pem \
  -new \
  -x509 \
  -days 365 \
  -out chain.crt
```

Сохраните резервную копию ключей и пароля в менеджере секретов или зашифрованном хранилище. `private.pem`, `private_encrypted.pem` и пароль являются секретами. Публичный сертификат `chain.crt` можно передавать вместе с подписью, но в исходный репозиторий его добавлять не требуется.

Официальная инструкция: [Plugin Signing](https://plugins.jetbrains.com/docs/intellij/plugin-signing.html).

### 3.2. Подключите подпись через переменные окружения

Добавьте в блок `intellijPlatform` файла `build.gradle.kts`:

```kotlin
intellijPlatform {
    // Существующие настройки проекта оставьте без изменений.

    signing {
        certificateChain = providers.environmentVariable("CERTIFICATE_CHAIN")
        privateKey = providers.environmentVariable("PRIVATE_KEY")
        password = providers.environmentVariable("PRIVATE_KEY_PASSWORD")
    }

    publishing {
        token = providers.environmentVariable("MARKETPLACE_PUBLISH_TOKEN")
        channels = listOf("default")
        hidden = false
    }
}
```

Не записывайте значения секретов в `build.gradle.kts`, `gradle.properties`, `plugin.xml`, README или GitHub Actions YAML.

Для локальной подписи задайте переменные в текущей сессии терминала:

```bash
export CERTIFICATE_CHAIN="$(cat "$HOME/.pem-chain-explorer-signing/chain.crt")"
export PRIVATE_KEY="$(cat "$HOME/.pem-chain-explorer-signing/private.pem")"
read -rsp "Private key password: " PRIVATE_KEY_PASSWORD
export PRIVATE_KEY_PASSWORD
printf '\n'
```

Проверьте проект и создайте подписанный ZIP:

```bash
gradle clean test signPlugin verifyPluginSignature verifyPlugin --no-daemon
```

Для загрузки используйте архив, созданный задачей `signPlugin` в `build/distributions/`, а не старый неподписанный ZIP от предыдущего `buildPlugin`. Перед загрузкой дополнительно установите этот ZIP в чистый экземпляр поддерживаемой IDEA и проверьте основной сценарий работы.

## 4. Первая публикация — только вручную

Первая версия любого плагина должна быть загружена через веб-интерфейс. Gradle и GitHub Actions можно использовать для последующих версий после создания карточки плагина.

1. Войдите в [JetBrains Marketplace](https://plugins.jetbrains.com/) под личным JetBrains Account.
2. В меню учётной записи выберите **Upload plugin**.
3. Примите **JetBrains Marketplace Developer Agreement**, если это первая публикация аккаунта.
4. Создайте или выберите Vendor profile. Для личной публикации выберите **Individual**.
5. Укажите действующие email и сайт разработчика. Заполните требуемый Marketplace статус trader/non-trader.
6. Загрузите подписанный ZIP.
7. Заполните форму:

   | Поле | Значение |
   |---|---|
   | License | `Apache License 2.0` |
   | Source code URL | `https://github.com/jfoboss/pem-chain-explorer` |
   | Tags | Только подходящие плагину теги из списка Marketplace |
   | Channel | `Stable` / канал по умолчанию |
   | Hidden | Не включать для обычной публичной публикации |

8. Отправьте форму и дождитесь результата автоматических проверок.
9. Откройте административную панель плагина, проверьте описание, ссылки, совместимость и добавьте скриншоты.

Официальная инструкция по форме: [Uploading a new plugin](https://plugins.jetbrains.com/docs/marketplace/uploading-a-new-plugin.html).

## 5. Проверка JetBrains

Каждый новый плагин и каждое обновление проходят автоматические проверки и ручную модерацию. Загрузка архива не означает немедленную публичную доступность.

Если через **3–4 рабочих дня** после загрузки нет уведомления о статусе, JetBrains рекомендует написать на [marketplace@jetbrains.com](mailto:marketplace@jetbrains.com).

При замечаниях модерации исправьте указанные метаданные или код, соберите новый артефакт и повторите отправку по инструкции JetBrains.

## 6. Последующие обновления

### Вариант A — вручную

1. Выпустите новую версию через существующий **Actions → Build, test and release → Run workflow**, выбрав `patch`, `minor` или `major`.
2. Подпишите исходники соответствующего релизного тега через `signPlugin`.
3. На странице плагина в Marketplace нажмите **Upload Update** и загрузите подписанный ZIP.
4. Сохраните канал `Stable`, если не нужен отдельный `alpha`, `beta` или `eap` канал.

### Вариант B — автоматически через GitHub Actions

Настраивайте этот вариант **только после успешной первой ручной публикации**.

#### 6.1. Создайте Marketplace token

1. Откройте профиль JetBrains Marketplace.
2. Перейдите в **My Tokens**.
3. Нажмите **Generate Token**, задайте понятное имя и сразу скопируйте токен.

#### 6.2. Создайте защищённое окружение GitHub

В репозитории откройте **Settings → Environments**, создайте окружение `marketplace` и включите **Required reviewers**. Это позволит подтверждать отправку в Marketplace отдельно от обычной сборки.

В настройках окружения добавьте secrets:

| Secret | Содержимое |
|---|---|
| `MARKETPLACE_PUBLISH_TOKEN` | Токен из **My Tokens** |
| `CERTIFICATE_CHAIN` | Полный текст `chain.crt` |
| `PRIVATE_KEY` | Полный текст приватного ключа |
| `PRIVATE_KEY_PASSWORD` | Пароль приватного ключа |

Не назначайте эти секреты job `build`, который выполняется для push и Pull Request. Не выводите их через `echo`, не сохраняйте в artifacts и не включайте в диагностические логи.

#### 6.3. Добавьте отдельную job публикации

Убедитесь, что конфигурация `signing` и `publishing` из раздела 3.2 уже добавлена в `build.gradle.kts`. Затем добавьте в `.github/workflows/build.yml` отдельную job на том же уровне, что `build` и `release`:

```yaml
  marketplace:
    needs: [build, release]
    if: github.event_name == 'workflow_dispatch'
    runs-on: ubuntu-latest
    environment: marketplace
    permissions:
      contents: read
    steps:
      - name: Check out released sources
        uses: actions/checkout@v4
        with:
          ref: ${{ needs.build.outputs.release_sha }}

      - name: Set up Java 21
        uses: actions/setup-java@v4
        with:
          distribution: temurin
          java-version: '21'

      - name: Set up Gradle
        uses: gradle/actions/setup-gradle@v4
        with:
          gradle-version: '9.9.2'

      - name: Sign and publish to JetBrains Marketplace
        env:
          MARKETPLACE_PUBLISH_TOKEN: ${{ secrets.MARKETPLACE_PUBLISH_TOKEN }}
          CERTIFICATE_CHAIN: ${{ secrets.CERTIFICATE_CHAIN }}
          PRIVATE_KEY: ${{ secrets.PRIVATE_KEY }}
          PRIVATE_KEY_PASSWORD: ${{ secrets.PRIVATE_KEY_PASSWORD }}
        run: gradle publishPlugin --no-daemon --stacktrace
```

`publishPlugin` автоматически запустит подпись, если заданы сертификат и приватный ключ. Канал `default` соответствует обычному стабильному каналу Marketplace; `hidden = false` означает публичный выпуск после одобрения.

После этой настройки обычный выпуск выполняется так:

1. Обновите change notes и отправьте изменения в `main`.
2. Откройте **Actions → Build, test and release → Run workflow**.
3. Выберите `patch`, `minor` или `major`.
4. Дождитесь тестов и GitHub Release.
5. Подтвердите запуск защищённого окружения `marketplace`.
6. Проверьте новую версию в административной панели Marketplace и дождитесь модерации.

Marketplace не принимает несколько артефактов с одной и той же версией. Не используйте `current` для повторной отправки версии, которая уже загружена в Marketplace; выпустите следующий SemVer-номер.

Официальные справочники:

- [Publishing a Plugin](https://plugins.jetbrains.com/docs/intellij/publishing-plugin.html);
- [IntelliJ Platform Gradle Plugin — Publishing and Signing](https://plugins.jetbrains.com/docs/intellij/tools-intellij-platform-gradle-plugin-extension.html);
- [Plugin updates](https://plugins.jetbrains.com/docs/marketplace/plugin-updates.html).

## 7. Типичные проблемы

### Marketplace отклоняет версию как уже существующую

Версия уже загружена ранее. Запустите workflow с `patch`, `minor` или `major`, обновите change notes и отправьте новый артефакт.

### `publishPlugin` возвращает 401 или 403

Проверьте Marketplace token, имя secret и доступность секретов именно окружению `marketplace`. Не публикуйте сам токен в issue или логах; при компрометации отзовите его и создайте новый.

### Подпись не создаётся

Проверьте `CERTIFICATE_CHAIN`, `PRIVATE_KEY` и `PRIVATE_KEY_PASSWORD`, затем локально выполните:

```bash
gradle signPlugin verifyPluginSignature --no-daemon
```

### ZIP загружен, но плагин не виден пользователям

Проверьте статус модерации и флаг **Hidden**. Зелёный GitHub Actions означает успешную сборку или отправку, но не заменяет одобрение JetBrains.

### IDEA по-прежнему предлагает обновления из GitHub

Это отдельный источник из `updatePlugins.xml`. После публикации в Marketplace выберите Marketplace как источник обновлений в карточке установленного плагина. GitHub-репозиторий можно оставить как альтернативный канал или удалить из **Manage Plugin Repositories**.

## 8. Правила безопасности для этого проекта

- Не публиковать приватные ключи подписи, пароли и Marketplace tokens.
- Не помещать секреты в Git, artifacts, screenshots, issues или Release notes.
- Не использовать пользовательские PEM-bundle и приватные ключи в тестах, документации и материалах Marketplace.
- Не выдавать внутреннюю валидность открытого bundle за доверие со стороны ОС или IDE.
- Хранить резервную копию ключа подписи отдельно от репозитория и ограничить доступ к окружению `marketplace`.
