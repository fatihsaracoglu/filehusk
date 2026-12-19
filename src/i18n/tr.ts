import type { ChunkErrorDetail, KdfLimit, PathProblem, UnknownPart } from '../core/error-text';
import type { Kind, Messages, What } from './en';

const nf = new Intl.NumberFormat('tr');
const files = (n: number) => `${nf.format(n)} dosya`;

const what = (w: What) => {
  if (w.name !== null) return `${w.name} dosyasını (${w.size})`;
  return w.emptyDirs ? `${files(w.files)}yı ve ${nf.format(w.emptyDirs)} boş klasörü (${w.size})` : `${files(w.files)}yı (${w.size})`;
};
const whose = (w: What) => (w.name !== null ? `${w.name} dosyasının (${w.size})` : `${files(w.files)}nın (${w.size})`);
const withCipher = (cipher: string, compressed: boolean) => `${compressed ? 'sıkıştırdıktan sonra ' : ''}${cipher} ile`;
const fromKeyFile = (name: string | null) => (name === null ? 'bir anahtar dosyasından' : `${name} anahtar dosyasından`);
const took = (time: string | null) => (time === null ? 'bir saniyeden kısa sürede' : `${time} sürede`);
const DONE: Record<Kind, string> = { encrypt: 'şifrelendi', decrypt: 'çözüldü', verify: 'doğrulandı' };

const chunk = (d: ChunkErrorDetail) => (d.total === undefined ? `${d.chunk + 1}. parça` : `${d.total} parçanın ${d.chunk + 1}. parçası`);

const PATHS: Record<PathProblem, string> = {
  empty: 'yol boş',
  long: 'yol çok uzun',
  absolute: 'mutlak yol',
  drive: 'sürücü harfi içeren yol',
  nul: 'yolda NUL karakteri var',
  backslash: 'yolda ters eğik çizgi var',
  unicode: 'yolda geçersiz Unicode var',
  segment: 'yolda boş bölüm var',
  dots: 'yolda "." veya ".." bölümü var',
};

const PARTS: Record<UnknownPart, string> = {
  mode: 'mod',
  cipher: 'şifreleme yöntemi',
  compression: 'sıkıştırma yöntemi',
  kdf: 'anahtar türetme işlevi',
  extension: 'başlık uzantısı',
};

const LIMITS: Record<KdfLimit, (v: number) => string> = {
  argon2Memory: (v) => `Argon2id belleği ${v} KiB`,
  argon2Passes: (v) => `Argon2id geçiş sayısı ${v}`,
  argon2Lanes: (v) => `Argon2id şerit sayısı ${v}`,
  scryptCost: (v) => `scrypt log2(N) ${v}`,
  scryptBlock: (v) => `scrypt r ${v}`,
  scryptParallel: (v) => `scrypt p ${v}`,
  scryptMemory: (v) => `scrypt belleği ${v} MiB`,
  pbkdf2Iterations: (v) => `PBKDF2 yineleme sayısı ${v}`,
};

export const tr: Messages = {
  pageTitle: 'Filehusk – Dosya ve klasörleri tarayıcınızda şifreleyin',
  encrypt: 'Şifrele',
  decrypt: 'Çöz',
  verifyOnly: 'Yalnızca doğrula',
  cancel: 'İptal',
  clear: 'Temizle',
  close: 'Kapat',
  done: 'Tamam',
  passphrase: 'Parola',
  keyFile: 'Anahtar dosyası',
  generatedKey: 'Oluşturulan anahtar',
  advancedSettings: 'Gelişmiş ayarlar',

  header: {
    mode: 'Mod',
    language: 'Dil',
    themes: { system: 'Otomatik', light: 'Açık', dark: 'Koyu' },
    theme: (name) => `Tema: ${name}`,
    changeTheme: (name) => `Tema: ${name}. Temayı değiştir`,
    help: 'Yardım',
    shortcuts: 'Klavye kısayolları (?)',
  },

  blocked: {
    title: 'Filehusk burada çalışamıyor',
    nothingSent: 'Hiçbir şey okunmadı veya gönderilmedi.',
    framed: 'Bu sayfa başka bir sayfanın içinde açılmış. Filehusk’ı kendi sekmesinde açın; böylece başka bir site düğmelerini örtemez veya taklit edemez.',
    insecure: 'Bu sayfa HTTPS üzerinden (veya localhost’tan) açılmalıdır. Tarayıcılar şifrelemeye yalnızca güvenli bağlamda izin verir.',
    noWebCrypto: 'Bu tarayıcı Web Crypto API’sini sunmuyor.',
    noModuleWorker: 'Bu tarayıcı, şifrelemeyi sayfadan ayrı tutan modül işçilerini (module worker) çalıştıramıyor.',
  },

  intro: {
    update: 'Filehusk’ın yeni bir sürümü hazır. Açık Filehusk sekmelerinin tümünü kapatıp Filehusk’ı yeniden açtığınızda kullanılacak.',
    encryptTitle: 'Dosyaları şifreleyin',
    decryptTitle: 'Dosyaların şifresini çözün',
    encrypt: 'Dosyalar bu cihazda okunur ve şifrelenir. Hiçbir şey yüklenmez.',
    decrypt: 'Filehusk, bir şey kaydetmeden önce her parçayı denetler. Hiçbir şey yüklenmez.',
  },

  step: {
    number: (n) => `${n}. adım`,
    complete: (n) => `${n}. adım, tamamlandı`,
  },

  files: {
    encryptTitle: 'Şifrelenecek dosyalar',
    decryptTitle: 'Çözülecek dosyalar',
    count: files,
    empty: 'boş',
    add: 'Dosya ekle',
    addFolder: 'Klasör ekle',
    dropHere: 'Dosya veya klasörleri buraya bırakın',
    dropEncrypt: 'Bu cihazda okunur, hiçbir yere yüklenmez.',
    dropDecrypt: '.filehusk dosyalarını ekleyin. Filehusk, neye ihtiyaç duyduklarını görmek için başlıklarını okur.',
    orPress: 'veya kısayol:',
    remove: (name) => `Kaldır: ${name}`,
    removeFolder: (name) => `Klasörü kaldır: ${name}`,
    removeUnreadable: (n) => `Okunamayan ${files(n)}yı kaldır`,
    showMore: (n) => `${nf.format(n)} öğe daha göster`,
    dismissAll: 'İletileri kapat',
    dismiss: 'Kapat',
    readingHeader: 'Başlık okunuyor…',
    kinds: { archive: 'Arşiv', 'named-file': 'Dosya, adı gizli', file: 'Dosya' },
    chunks: (size) => `${size} parçalar`,
    compressed: 'sıkıştırılmış',
    needs: (list) => `gereken: ${list.map((c) => ({ passphrase: 'parola', keyFile: 'anahtar dosyası', rawKey: 'oluşturulan anahtar' })[c]).join(' + ')}`,
  },

  notices: {
    skippedOne: (path, why) => `${path} atlandı: ${why}`,
    skippedMany: (n, path, why) => `${nf.format(n)} öğe atlandı; örneğin ${path}: ${why}`,
    duplicates: (n) => `${files(n)} zaten listede.`,
    emptyFolders: 'Bu tarayıcı boş klasörleri göremez; varsa listeye eklenmedi.',
    switchedToDecrypt: (n) =>
      n === 1 ? 'Bu bir Filehusk dosyası olduğu için çözme moduna geçildi.' : 'Bunlar Filehusk dosyaları olduğu için çözme moduna geçildi.',
    encryptInstead: () => 'Bunun yerine yeniden şifrele',
    switchedToEncrypt: (n) =>
      n === 1 ? 'Bu bir Filehusk dosyası olmadığı için şifreleme moduna geçildi.' : 'Bunlar Filehusk dosyaları olmadığı için şifreleme moduna geçildi.',
    alreadyEncrypted: (n) => `${files(n)} zaten Filehusk ile şifrelenmiş. Yeniden şifrelemek mümkündür ama nadiren istenir.`,
    pickerRefused: (why) => (why ? `Tarayıcı seçim penceresini açmadı: ${why}` : 'Tarayıcı seçim penceresini açmadı.'),
    noWordList: 'Kelime listesi yüklenemedi, bu yüzden parola oluşturulmadı.',
    noDestination: (why) => `Kayıt yeri açılamadı: ${why}`,
  },

  key: {
    title: 'Anahtar',
    source: 'Anahtarın kaynağı',
    modes: { passphrase: 'Parola', keyfile: 'Anahtar dosyası', both: 'İkisi de', random: 'Rastgele anahtar' },
    cleared: 'Parolanız ve anahtarlarınız, 5 dakika işlem yapılmadığı için temizlendi.',
    show: 'Göster',
    hide: 'Gizle',
    generate: 'Oluştur',
    generateHint: 'EFF listesinden rastgele altı İngilizce kelime. Bir yere yazın.',
    confirm: 'Parolayı doğrulayın',
    choose: 'Anahtar dosyası seç…',
    change: 'Değiştir…',
    remove: 'Kaldır',
    keyFileHint: 'Herhangi bir dosya olabilir, örneğin bir fotoğraf. Birebir kopyasını saklayın: tek bir baytı bile değişirse bu dosyaların şifresi çözülemez.',
    randomHint:
      'Başlattığınızda 256 bitlik yeni bir anahtar oluşturulur ve size bir kez gösterilir. Sonucu başka hiçbir şey çözemez, bu yüzden anahtarı kaydetmeniz gerekir.',
  },

  unlock: {
    title: 'Kilidi açın',
    neededBy: (n, all) => `${nf.format(all)} dosyadan ${nf.format(n)} tanesi için gerekli.`,
    reading: 'Dosya başlıkları okunuyor…',
    addFirst: 'Önce dosya ekleyin. Filehusk yalnızca gerekenleri sorar.',
    keyFileHint: 'Bu dosyalar şifrelenirken kullanılan dosyanın aynısı.',
    rawKeyHint: 'Bu dosyalar şifrelenirken gösterilen 43 karakterlik anahtar.',
  },

  strength: {
    checking: 'Denetleniyor…',
    labels: ['Zayıf', 'Zayıf', 'Orta', 'İyi', 'Güçlü'],
    good: 'Uzun ve tahmin edilmesi zor.',
    generated: (words, bits) => `${nf.format(words)} rastgele kelime · ${bits} bit`,
    warnings: {
      straightRow: 'Klavyede yan yana duran tuşlar kolay tahmin edilir.',
      keyPattern: 'Kısa klavye desenleri kolay tahmin edilir.',
      simpleRepeat: '"aaa" gibi yinelenen karakterler kolay tahmin edilir.',
      extendedRepeat: '"abcabcabc" gibi yinelenen desenler kolay tahmin edilir.',
      sequences: '"abc" gibi yaygın karakter dizileri kolay tahmin edilir.',
      recentYears: 'Yakın yıllar kolay tahmin edilir.',
      dates: 'Tarihler kolay tahmin edilir.',
      topTen: 'Bu, en çok kullanılan parolalardan biri.',
      topHundred: 'Bu, çok sık kullanılan bir parola.',
      common: 'Bu, yaygın kullanılan bir parola.',
      similarToCommon: 'Bu, yaygın kullanılan bir parolaya benziyor.',
      wordByItself: 'Tek kelimeler kolay tahmin edilir.',
      namesByThemselves: 'Tek başına ad veya soyadlar kolay tahmin edilir.',
      commonNames: 'Yaygın ad ve soyadlar kolay tahmin edilir.',
      userInputs: 'Kişisel bilgiler veya bu sayfayla ilgili bilgiler içermemelidir.',
      pwned: 'Parolanız internetteki bir veri sızıntısında açığa çıkmış.',
    },
    suggestions: {
      l33t: '"a" yerine "@" gibi tahmin edilebilir harf değişikliklerinden kaçının.',
      reverseWords: 'Yaygın kelimelerin tersten yazılışından kaçının.',
      allUppercase: 'Harflerin tümünü değil, bazılarını büyük yazın.',
      capitalization: 'Yalnızca ilk harfi değil, başka harfleri de büyük yazın.',
      dates: 'Sizinle ilişkili tarih ve yıllardan kaçının.',
      recentYears: 'Yakın yıllardan kaçının.',
      associatedYears: 'Sizinle ilişkili yıllardan kaçının.',
      sequences: 'Yaygın karakter dizilerinden kaçının.',
      repeated: 'Yinelenen kelime ve karakterlerden kaçının.',
      longerKeyboardPattern: 'Daha uzun klavye desenleri kullanın ve yazma yönünü birkaç kez değiştirin.',
      anotherWord: 'Daha az yaygın kelimeler ekleyin.',
      useWords: 'Birden çok kelime kullanın, ancak yaygın deyişlerden kaçının.',
      noNeed: 'Simge, rakam veya büyük harf kullanmadan da güçlü parolalar oluşturabilirsiniz.',
      pwned: 'Bu parolayı başka yerlerde kullanıyorsanız değiştirin.',
    },
  },

  save: {
    title: 'Kaydetme',
    packaging: 'Dosyaların nasıl paketleneceği',
    archive: 'Tek arşiv',
    perFile: 'Her dosya ayrı',
    archiveName: 'Arşiv adı',
    archiveHint: 'İçindeki klasör yapısı, adlar ve boyutlar gizli kalır. Yalnızca toplam boyut görünür.',
    hideNames: 'Dosya adlarını gizle',
    hideNamesHint: 'Her dosyaya rastgele bir ad verilir; gerçek adı dosyanın içinde şifreli olarak saklanır.',
    where: 'Konum',
    decryptHint:
      'Her parça kaydedilmeden önce doğrulanır. Bir dosya başarısız olursa ondan hiçbir şey saklanmaz ve Filehusk hangi parçanın başarısız olduğunu söyler.',
    streamTier: 'Bu tarayıcı klasöre kaydedemez, bu yüzden sonuçlar indirme olarak gelir. Chrome veya Edge doğrudan klasöre kaydedebilir.',
    memoryTier: 'Bu tarayıcı her sonucu indirilene kadar bellekte tutar, bu yüzden 1 GB’ın altında kalın. Chrome veya Edge her boyutu doğrudan yazabilir.',
  },

  names: {
    archive: 'arşiv',
    encryptedFiles: 'Şifreli dosyalar',
    decryptedFiles: 'Çözülen dosyalar',
    encryptedSuffix: ' (şifreli)',
    decryptedSuffix: ' (çözüldü)',
    fileType: 'Filehusk dosyası',
  },

  advanced: {
    cipher: 'Şifreleme yöntemi',
    aesNote: 'Varsayılan. Neredeyse her cihazda donanımla hızlandırılır.',
    xchachaNote: 'Yazılımda hızlıdır, uzun ve rastgele nonce değerleri kullanır.',
    kdf: 'Anahtar türetme',
    kdfOff: 'Yalnızca parolayla kullanılır.',
    argon2Note: 'Önerilir. Çok bellek gerektirdiği için GPU ile tahmin etmek pahalıdır.',
    scryptNote: 'Çok bellek gerektirir. Argon2id’nin kabul edilmediği yerlerde iyi bir seçimdir.',
    pbkdf2Note: 'Yalnızca uyumluluk veya FIPS ortamları için. GPU ile saldırmak çok daha ucuzdur.',
    memory: 'Bellek',
    passes: 'Geçiş',
    lanes: 'Şerit',
    cost: 'Maliyet (log₂ N)',
    blockSize: 'Blok boyutu r',
    parallelism: 'Paralellik p',
    iterations: 'Yineleme',
    usesMemory: (size) => `${size} bellek kullanır.`,
    measuring: 'Ölçülüyor…',
    calibrate: '1 saniyeye ayarla',
    calibrated: (seconds) => `Bu cihazda yaklaşık ${seconds} sn.`,
    calibrationFailed: 'Ayarlama başarısız oldu.',
    reset: 'Sıfırla',
    data: 'Veri',
    chunkSize: 'Parça boyutu',
    default: 'varsayılan',
    compress: 'Şifrelemeden önce sıkıştır',
    compressHint: 'Varsayılan olarak kapalıdır: sıkıştırılmış çıktının boyutu içerik hakkında bilgi verebilir.',
    times: 'Değiştirilme zamanlarını koru',
    timesArchive: 'Arşivin içinde saklanır.',
    timesPerFile: 'Yalnızca tek arşivle mümkündür.',
  },

  kdf: {
    argon2id: (memory, passes) => `Argon2id (${memory}, ${nf.format(passes)} geçiş)`,
    scrypt: (logN, memory) => `scrypt (N = 2^${logN}, ${memory})`,
    pbkdf2: (iterations) => `PBKDF2-SHA-256 (${nf.format(iterations)} yineleme)`,
    none: 'anahtar türetme yok',
  },

  plan: {
    addToEncrypt: 'Şifrelemek için dosya veya klasör ekleyin.',
    addToDecrypt: 'Çözmek için .filehusk dosyaları ekleyin.',
    enterNewPassphrase: 'Bir parola girin.',
    confirmPassphrase: 'Doğrulamak için parolayı yeniden yazın.',
    passphraseMismatch: 'İki parola aynı değil.',
    chooseNewKeyFile: 'Bir anahtar dosyası seçin.',
    newKeyFileEmpty: 'Anahtar dosyası boş. İçinde veri olan bir dosya seçin.',
    archiveNameSlash: 'Arşiv adında / veya \\ bulunamaz.',
    badKdf: 'Bu anahtar türetme ayarlarına izin verilmiyor.',
    enterPassphrase: 'Parolayı girin.',
    chooseKeyFile: 'Anahtar dosyasını seçin.',
    keyFileEmpty: 'Anahtar dosyası boş, bu yüzden doğru dosya olamaz.',
    enterRawKey: 'Bu dosyalar şifrelenirken gösterilen anahtarı girin.',
    incompleteRawKey: 'Bu anahtar eksik veya hatalı. 43 karakter (veya 64 onaltılık basamak) olmalıdır.',
    unreadableOne: (path) => `${path} çözülemiyor. Devam etmek için kaldırın.`,
    unreadableMany: (n) => `${files(n)} çözülemiyor. Devam etmek için bunları kaldırın.`,

    encryptArchive: (w, output, cipher, compressed) => `${what(w)} ${withCipher(cipher, compressed)} şifreler ve tek bir arşive koyar: ${output}.`,
    encryptOne: (w, output, cipher, compressed) => `${what(w)} ${withCipher(cipher, compressed)} şifreler: ${output}.`,
    encryptEach: (w, hideNames, cipher, compressed) =>
      `${what(w)} ${withCipher(cipher, compressed)} tek tek şifreler ve adlarını ${hideNames ? 'gizler' : 'korur'}.`,
    fromPassphrase: (kdf) => `Anahtar, parolanızdan ${kdf} ile türetilir.`,
    fromKeyFile: (name) => `Anahtar, ${fromKeyFile(name)} gelir.`,
    fromBoth: (kdf, name) => `Anahtar hem parolanızdan (${kdf} ile) hem de ${fromKeyFile(name)} türetilir.`,
    fromRandom: 'Başlamadan önce yeni bir rastgele anahtar oluşturulur ve size bir kez gösterilir.',
    decrypt: (w, using) => {
      const names = using.map((c) => ({ passphrase: 'parolanızla', keyFile: 'anahtar dosyasıyla', rawKey: 'oluşturulan anahtarla' })[c]);
      return `${whose(w)} şifresini ${names.length ? `${names.join(' ve ')} ` : ''}çözer.`;
    },

    chooseWhere: 'Nereye kaydedileceğini siz seçersiniz.',
    chooseFolder: 'Kaydedileceği klasörü siz seçersiniz.',
    filesIntoFolder: (folder) => `Bir klasör seçersiniz; dosyalar onun içinde “${folder}” adlı yeni bir klasöre kaydedilir.`,
    resultsIntoFolder: (folder) => `Bir klasör seçersiniz; sonuçlar onun içinde “${folder}” adlı yeni bir klasöre kaydedilir.`,
    downloads: (outputs, streamed) => {
      const where = streamed ? 'İndirilenler klasörüne' : 'her şey bittiğinde';
      return outputs > 1 ? `${files(outputs)}nın her biri ${where} ayrı ayrı indirilir.` : `Sonuç ${where} indirilir.`;
    },
    resultsDownload: (streamed, archives) => {
      const tar = archives ? '; bu tarayıcı klasör kaydedemediği için arşivler .tar dosyası olarak gelir' : '';
      return `Sonuçlar ${streamed ? 'İndirilenler klasörüne' : 'her şey bittiğinde'} indirilir${tar}.`;
    },

    leaksSizes: 'Şifreli dosyaları görebilen biri, kaç dosya olduğunu ve her birinin yaklaşık boyutunu yine de görebilir.',
    leaksNames: 'Şifreli dosyaları görebilen biri; adlarını, klasör yapısını ve her birinin yaklaşık boyutunu yine de görebilir.',
    losesFolders: 'Bu tarayıcı klasör kaydedemez, bu yüzden klasör yapısı kaybolur. Korumak için “Tek arşiv” seçeneğini kullanın.',
    losesEmptyFolders: (n) => `Adlar gizlendiğinde ${nf.format(n)} boş klasör korunamaz.`,
    tooBig: (size) =>
      `Toplam boyut ${size}. Bu tarayıcı sonucu indirmeden önce bellekte tutmak zorunda olduğu için işlem başarısız olabilir. Chrome veya Edge her boyutu doğrudan yazabilir.`,
  },

  run: {
    toContinue: (problem) => `Devam etmek için: ${problem}`,
    shortcut: 'Ctrl+Enter veya ⌘+Enter',
    progress: 'İlerleme',
    starting: 'Başlatılıyor…',
    cancelling: 'İptal ediliyor…',
    derivingKey: 'Parolanızdan anahtar türetiliyor…',
    working: { encrypt: 'Şifreleniyor…', decrypt: 'Çözülüyor…', verify: 'Doğrulanıyor…' },
    workingOn: (kind, name) => `${{ encrypt: 'Şifreleniyor', decrypt: 'Çözülüyor', verify: 'Doğrulanıyor' }[kind]}: ${name}`,
    started: { encrypt: 'Şifreleme başladı.', decrypt: 'Çözme başladı.', verify: 'Doğrulama başladı.' },
    doneOf: (done, total) => `${done} / ${total}`,
    perSecond: (size) => `${size}/sn`,
    timeLeft: (time) => `${time} kaldı`,
  },

  results: {
    title: 'Son işlemler',
    status: { done: 'Tamam', verified: 'Sağlam', failed: 'Başarısız', stopped: 'Durduruldu', note: 'Not' },
    verified: 'Her parça doğrulandı. Hiçbir şey kaydedilmedi.',
    jobs: { encrypt: 'Şifreleme', decrypt: 'Çözme', verify: 'Doğrulama' },
    cancelled: (someKept) =>
      someKept
        ? 'İptal edildi. Daha önce tamamlanan dosyalar saklandı; yarım kalan dosyadan hiçbir şey saklanmadı.'
        : 'İptal edildi. Yarım kalan dosyadan hiçbir şey saklanmadı.',
    emptyFolders: 'Boş klasörler',
    emptyFoldersLost: (n) => `${nf.format(n)} boş klasör korunmadı: adı gizlenen dosyalar bunları kaydedemez.`,
    newFolder: 'Sonuçların kaydedildiği yeni klasör.',
    names: 'Adlar',
    renamed: (n) => `${files(n)} farklı bir adla kaydedildi, çünkü ad zaten kullanılıyordu veya orada izin verilmiyordu.`,
    folders: 'Klasörler',
    flattened: 'Bu tarayıcı klasör kaydedemez, bu yüzden dosyalar yalnızca adlarıyla kaydedildi.',
    stoppedAfter: (kind, n) => `${files(n)} ${DONE[kind]}, sonra durduruldu`,
    someFailed: (kind, ok, all, failed) => `${nf.format(all)} dosyadan ${nf.format(ok)} tanesi ${DONE[kind]}, ${nf.format(failed)} tanesi başarısız oldu`,
    archived: (n, time) => `${files(n)} ${took(time)} tek bir arşive şifrelendi`,
    finished: (kind, n, time) => `${files(n)} ${took(time)} ${DONE[kind]}`,
  },

  dialogs: {
    goBack: 'Geri dön',
    closeEsc: 'Kapat (Esc)',
    weakTitle: 'Bu parola kolay tahmin edilir',
    weakBody: (label, warning) =>
      `Değerlendirme: “${label}”. ${warning ? `${warning} ` : ''}Şifreli dosyaları ele geçiren biri, donanımının izin verdiği hızda çevrimdışı tahminler deneyebilir. Daha uzun bir parola veya “Oluştur” düğmesi çok daha güvenlidir.`,
    weakConfirm: 'Yine de şifrele',
    largeTitle: 'Bu tarayıcı için çok büyük olabilir',
    largeBody: (size) =>
      `${size} veri, indirilmeden önce burada bellekte tutulmak zorunda ve sekmenin belleği yetmeyebilir. Chrome veya Edge her boyutu doğrudan diske yazabilir.`,
    largeConfirm: 'Yine de dene',
    keyTitle: 'Bu anahtarı şimdi kaydedin',
    keyBody: 'Bu dosyaların şifresini yalnızca bu anahtar çözebilir. Filehusk anahtarı bir kez gösterir ve saklamaz.',
    keyConfirm: 'Bu anahtarla şifrele',
    keySaved: 'Bu anahtarı güvenli bir yere kaydettim. Anahtar olmadan dosyaların şifresini kimse çözemez.',
    copy: 'Kopyala',
    copied: 'Kopyalandı. Bu cihazı başkaları da kullanıyorsa sonra panoyu temizleyin.',
    copyBlocked: 'Kopyalama engellendi. Anahtarı seçip kendiniz kopyalayın.',
  },

  help: {
    title: 'Klavye kısayolları',
    or: 'veya',
    addFiles: 'Dosya ekle',
    run: 'Şifrele veya çöz',
    cancel: 'Çalışan işlemi iptal et veya pencereyi kapat',
    show: 'Bu listeyi göster',
    privacy: 'Her şey bu sekmede gerçekleşir. Dosyalar, parolalar ve anahtarlar bu cihazdan çıkmaz: sayfanın ağ isteği yapmasına izin verilmez.',
  },

  errors: {
    technical: (detail) => `Teknik hata: ${detail}`,
    unexpected: (name) => `Beklenmeyen iç hata (${name}).`,
    cancelled: 'İşlem iptal edildi.',
    downloadCancelled: 'İndirme tarayıcıda iptal edildi.',
    downloadHelper: 'İndirme yardımcısı yanıt vermedi.',
    downloadNotStarted: 'Tarayıcı indirmeyi başlatmadı.',
    notVault: 'Bu bir Filehusk dosyası değil (dosya imzası uyuşmuyor).',
    notVaultShort: 'Bu bir Filehusk dosyası değil (çok kısa).',
    version: (found, supported) => `Bu dosya ${found}. biçim sürümünü kullanıyor; bu uygulama ${supported}. sürümü okur.`,
    unknownPart: (part, id) => `Bu dosyada bilinmeyen bir ${PARTS[part]} var (kimlik ${id}). Uygulamanın daha yeni bir sürümüyle oluşturulmuş olabilir.`,
    invalidHeader: (detail) => `Dosya başlığı geçersiz (${detail}).`,
    invalidArchive: (detail) => `Dosyanın içindeki arşiv geçersiz (${detail}).`,
    kdfLimit: (limit, value, min, max) =>
      `Anahtar türetme ayarları güvenli aralığın dışında: ${LIMITS[limit](value)} (izin verilen ${min}–${max}).`,
    passphraseEmpty: 'Parola boş.',
    keyFileEmpty: 'Anahtar dosyası boş. İçeriği olan bir dosya seçin.',
    needsPassphrase: 'Bu dosya için parola gerekli.',
    needsKeyFile: 'Bu dosya için anahtar dosyası gerekli.',
    needsRawKey: 'Bu dosya için 256 bitlik anahtarı gerekli.',
    rawKeyLength: 'Anahtar tam olarak 256 bit (32 bayt) olmalıdır.',
    wrongKey: 'Parola veya anahtar dosyası yanlış. Doğru olduğundan eminseniz dosya değiştirilmiş olabilir.',
    nameModified: 'Dosya başlığı değiştirilmiş: saklanan dosya adı doğrulanamadı.',
    chunkFailed: (d) => `Dosya değiştirilmiş, kesilmiş veya sonuna veri eklenmiş (${chunk(d)} doğrulanamadı).`,
    truncatedHeader: 'Dosya kesilmiş: başlığı eksik.',
    truncatedEmpty: 'Dosya kesilmiş: başlığı var ama şifreli veri yok.',
    truncatedIn: (d) => `Dosya kesilmiş: ${chunk(d)} yarım kalmış.`,
    truncatedAfter: (d) => `Dosya kesilmiş: son parçası eksik (dosyadaki en son bölüm: ${chunk(d)}).`,
    trailingData: (d) => `Dosyanın son parçasından sonra fazladan veri eklenmiş (${chunk(d)}).`,
    emptyLastChunk: 'Dosya bozuk: boş bir parçayla bitiyor.',
    decompression: 'Şifresi çözülen verinin sıkıştırması açılamadı.',
    unsafePath: (problem) => `Güvenli olmayan yol reddedildi: ${PATHS[problem]}.`,
    samePath: 'Seçilen iki öğenin yolu aynı.',
    fileAndFolder: 'Bir dosya ile bir klasörün yolu aynı.',
    sameOutput: 'İki şifreli dosya çözüldüğünde aynı yola yazılıyor.',
    fileChanged: 'Bir dosyanın boyutu okunurken değişti. Yeniden deneyin.',
    tooManyChunks: 'Dosyada biçimin izin verdiğinden fazla parça var.',
    tooManyFiles: 'Tek bir işlem için çok fazla dosya var.',
    notTakenBack: 'Durduruldu: başarısız olan dosyanın bir bölümü zaten kaydedilmişti ve geri alınamadı, bu yüzden başka bir şey yazılmadı.',
    noFreeName: 'Kullanılabilir bir dosya adı bulunamadı.',
  },
};
