# PMYS LDAP

PMYS Politika modülünün kullanıcı ve grup dizinini OpenLDAP üzerinde çalıştırır. İlk açılışta dizin kökünü oluşturur. Sonraki açılışlarda kayıtları `/var/lib/ldap` biriminden okur.

[PMYS 0.1.8](https://github.com/ozgurentegrasyon-pmys/pmys/tree/v0.1.8) · [Docker Hub](https://hub.docker.com/r/cserma/pmys-ldap/tags?name=0.1.8)

## Derleme

```sh
docker build -t pmys-ldap .
```

İmaj Linux/amd64 içindir. PMYS kurulumu dizin kökünü `LDAP_BASE_DN`, yönetici hesabını `LDAP_USER_DN` ve en az 24 karakterlik kalıcı parolayı `LDAP_PASSWORD` ile sağlar. Sağlık denetimi yerel LDAP bağlantısında yönetici hesabını doğrular. Birimler ve Politika bağlantısı ana projede tanımlanır. [PMYS kurulumu](https://github.com/ozgurentegrasyon-pmys/pmys)

Kod GNU Genel Kamu Lisansı’nın 3. sürümüyle dağıtılır. [Lisans](LICENSE)
