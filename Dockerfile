FROM php:8.5-apache-bookworm

RUN apt-get update \
    && apt-get install -y --no-install-recommends libpq-dev libonig-dev unzip zip python3 util-linux \
    && docker-php-ext-install -j"$(nproc)" pdo_pgsql mbstring \
    && rm -rf /var/lib/apt/lists/*

COPY --from=composer:2 /usr/bin/composer /usr/local/bin/composer

ENV APP_ENV=prod APP_DEBUG=0 ALLOW_REGISTRATION=1 MAILER_DSN=null://null
WORKDIR /var/www/html

RUN printf '%s\n' \
    '<VirtualHost *:80>' \
    '    DocumentRoot /var/www/html/public' \
    '    <Directory /var/www/html/public>' \
    '        AllowOverride None' \
    '        Options -Indexes' \
    '        Require all granted' \
    '        DirectoryIndex index.php' \
    '        FallbackResource /index.php' \
    '    </Directory>' \
    '</VirtualHost>' > /etc/apache2/sites-available/000-default.conf \
    && cp "$PHP_INI_DIR/php.ini-production" "$PHP_INI_DIR/php.ini"

COPY . .
RUN mkdir -p public/downloads \
    && rm -f public/downloads/datensis-safe-extension.zip \
    && cd chrome-extension \
    && zip -q -r ../public/downloads/datensis-safe-extension.zip \
        manifest.json popup.html popup.css popup.js service-worker.js site-assistant.js account-sharing.js \
        hash-wasm-argon2id-4.12.0.min.js HASH-WASM-LICENSE.txt icons \
    && unzip -tq ../public/downloads/datensis-safe-extension.zip

RUN touch .env \
    && COMPOSER_ALLOW_SUPERUSER=1 composer install --no-dev --no-interaction --prefer-dist --optimize-autoloader --no-scripts \
    && install -d -o www-data -g www-data var var/cache var/log

RUN printf '%s\n' 'variables_order = "EGPCS"' > "$PHP_INI_DIR/conf.d/99-datensis-env.ini"

EXPOSE 80

CMD ["sh", "-ec", "case \"${DATENSIS_POSTGRES_URL:-}\" in postgresql://*|postgres://*) ;; *) echo \"DATENSIS_POSTGRES_URL doit contenir une URL PostgreSQL.\" >&2; exit 1;; esac; exec apache2-foreground"]
