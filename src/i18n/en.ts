import { ERROR_TEXT } from '../core/error-text';

const nf = new Intl.NumberFormat('en');
const count = (n: number, one: string, many = `${one}s`) => `${nf.format(n)} ${n === 1 ? one : many}`;

/** What a job works on. `name` is set when it is a single file. */
export interface What {
  readonly name: string | null;
  readonly files: number;
  readonly emptyDirs: number;
  readonly size: string;
}
export type Kind = 'encrypt' | 'decrypt' | 'verify';
export type Credential = 'passphrase' | 'keyFile' | 'rawKey';

const what = (w: What) =>
  w.name !== null ? `${w.name} (${w.size})` : `${count(w.files, 'file')}${w.emptyDirs ? ` and ${count(w.emptyDirs, 'empty folder')}` : ''} (${w.size})`;
const withCipher = (cipher: string, compressed: boolean) => `with ${cipher}${compressed ? ' after compressing' : ''}`;
const keyFile = (name: string | null) => (name === null ? 'a key file' : `the key file ${name}`);
const took = (time: string | null) => (time === null ? 'in under a second' : `in ${time}`);
const DONE: Record<Kind, string> = { encrypt: 'encrypted', decrypt: 'decrypted', verify: 'verified' };

export const en = {
  pageTitle: 'Filehusk – Encrypt files and folders in your browser',
  encrypt: 'Encrypt',
  decrypt: 'Decrypt',
  verifyOnly: 'Verify only',
  cancel: 'Cancel',
  clear: 'Clear',
  close: 'Close',
  done: 'Done',
  passphrase: 'Passphrase',
  keyFile: 'Key file',
  generatedKey: 'Generated key',
  advancedSettings: 'Advanced settings',

  header: {
    mode: 'Mode',
    language: 'Language',
    themes: { system: 'Auto', light: 'Light', dark: 'Dark' },
    theme: (name: string) => `Theme: ${name}`,
    changeTheme: (name: string) => `Theme: ${name}. Change theme`,
    help: 'Help',
    shortcuts: 'Keyboard shortcuts (?)',
  },

  blocked: {
    title: 'Filehusk can’t run here',
    nothingSent: 'Nothing was read or sent anywhere.',
    framed: 'This page was opened inside another page. Open Filehusk in its own tab, so no other site can cover or imitate its buttons.',
    insecure: 'This page must be opened over HTTPS (or from localhost). Browsers only allow encryption in a secure context.',
    noWebCrypto: 'This browser does not provide the Web Crypto API.',
    noModuleWorker: 'This browser cannot run module workers, which keep encryption off the page.',
  },

  intro: {
    update: 'A new version of Filehusk is ready. It is used the next time you open Filehusk with no other Filehusk tabs open.',
    encryptTitle: 'Encrypt files',
    decryptTitle: 'Decrypt files',
    encrypt: 'Files are read and encrypted on this device. Nothing is uploaded.',
    decrypt: 'Filehusk checks every chunk before anything is saved. Nothing is uploaded.',
  },

  step: {
    number: (n: number) => `Step ${n}`,
    complete: (n: number) => `Step ${n}, complete`,
  },

  files: {
    encryptTitle: 'Files to encrypt',
    decryptTitle: 'Files to decrypt',
    count: (n: number) => count(n, 'file'),
    empty: 'empty',
    add: 'Add files',
    addFolder: 'Add folder',
    dropHere: 'Drop files or folders here',
    dropEncrypt: 'They are read on this device and never uploaded.',
    dropDecrypt: 'Add .filehusk files. Filehusk reads their headers to see what they need.',
    orPress: 'or press',
    remove: (name: string) => `Remove ${name}`,
    removeFolder: (name: string) => `Remove folder ${name}`,
    removeUnreadable: (n: number) => `Remove ${count(n, 'unreadable file')}`,
    showMore: (n: number) => `Show ${count(n, 'more item')}`,
    dismissAll: 'Dismiss messages',
    dismiss: 'Dismiss',
    readingHeader: 'Reading header…',
    kinds: { archive: 'Archive', 'named-file': 'File, name hidden', file: 'File' },
    chunks: (size: string) => `${size} chunks`,
    compressed: 'compressed',
    needs: (list: readonly Credential[]) => `needs ${list.map((c) => ({ passphrase: 'passphrase', keyFile: 'key file', rawKey: 'generated key' })[c]).join(' + ')}`,
  },

  notices: {
    skippedOne: (path: string, why: string) => `Skipped ${path}: ${why}`,
    skippedMany: (n: number, path: string, why: string) => `Skipped ${count(n, 'item')}; for example ${path}: ${why}`,
    duplicates: (n: number) => `${count(n, 'file was', 'files were')} already in the list.`,
    emptyFolders: 'This browser can’t see empty folders, so any are left out.',
    switchedToDecrypt: (n: number): string =>
      n === 1 ? 'This is a Filehusk file, so Filehusk switched to Decrypt.' : 'These are Filehusk files, so Filehusk switched to Decrypt.',
    encryptInstead: (n: number): string => (n === 1 ? 'Encrypt it again instead' : 'Encrypt them again instead'),
    switchedToEncrypt: (n: number): string =>
      n === 1 ? 'This isn’t a Filehusk file, so Filehusk switched to Encrypt.' : 'These aren’t Filehusk files, so Filehusk switched to Encrypt.',
    alreadyEncrypted: (n: number) => `${count(n, 'file is', 'files are')} already encrypted with Filehusk. Encrypting again works, but is rarely what you want.`,
    pickerRefused: (why: string | null): string => (why ? `The browser refused to open the picker: ${why}` : 'The browser refused to open the picker.'),
    noWordList: 'The word list could not be loaded, so no passphrase was generated.',
    noDestination: (why: string) => `Couldn’t open the destination: ${why}`,
  },

  key: {
    title: 'Key',
    source: 'What the key comes from',
    modes: { passphrase: 'Passphrase', keyfile: 'Key file', both: 'Both', random: 'Random key' },
    cleared: 'Your passphrase and keys were cleared after 5 minutes without activity.',
    show: 'Show',
    hide: 'Hide',
    generate: 'Generate',
    generateHint: 'Six random words from the EFF list. Write them down.',
    confirm: 'Confirm passphrase',
    choose: 'Choose key file…',
    change: 'Change…',
    remove: 'Remove',
    keyFileHint: 'Any file works, such as a photo. Keep an exact copy: if it changes by a single byte, these files can’t be decrypted.',
    randomHint: 'A new 256-bit key is made when you start, and shown to you once. Nothing else can decrypt the result, so you have to save it.',
  },

  unlock: {
    title: 'Unlock',
    neededBy: (n: number, all: number) => `Needed by ${nf.format(n)} of ${nf.format(all)} files.`,
    reading: 'Reading the file headers…',
    addFirst: 'Add files first. Filehusk asks only for what they need.',
    keyFileHint: 'The exact file used when these were encrypted.',
    rawKeyHint: 'The 43-character key shown when these files were encrypted.',
  },

  /** The keys of `warnings` and `suggestions` are fixed by zxcvbn. */
  strength: {
    checking: 'Checking…',
    labels: ['Weak', 'Weak', 'Fair', 'Good', 'Strong'],
    good: 'Long and unpredictable.',
    generated: (words: number, bits: string) => `${count(words, 'random word')} · ${bits} bits`,
    warnings: {
      straightRow: 'Straight rows of keys on your keyboard are easy to guess.',
      keyPattern: 'Short keyboard patterns are easy to guess.',
      simpleRepeat: 'Repeated characters like "aaa" are easy to guess.',
      extendedRepeat: 'Repeated character patterns like "abcabcabc" are easy to guess.',
      sequences: 'Common character sequences like "abc" are easy to guess.',
      recentYears: 'Recent years are easy to guess.',
      dates: 'Dates are easy to guess.',
      topTen: 'This is a heavily used password.',
      topHundred: 'This is a frequently used password.',
      common: 'This is a commonly used password.',
      similarToCommon: 'This is similar to a commonly used password.',
      wordByItself: 'Single words are easy to guess.',
      namesByThemselves: 'Single names or surnames are easy to guess.',
      commonNames: 'Common names and surnames are easy to guess.',
      userInputs: 'There should not be any personal or page related data.',
      pwned: 'Your password was exposed by a data breach on the Internet.',
    },
    suggestions: {
      l33t: "Avoid predictable letter substitutions like '@' for 'a'.",
      reverseWords: 'Avoid reversed spellings of common words.',
      allUppercase: 'Capitalize some, but not all letters.',
      capitalization: 'Capitalize more than the first letter.',
      dates: 'Avoid dates and years that are associated with you.',
      recentYears: 'Avoid recent years.',
      associatedYears: 'Avoid years that are associated with you.',
      sequences: 'Avoid common character sequences.',
      repeated: 'Avoid repeated words and characters.',
      longerKeyboardPattern: 'Use longer keyboard patterns and change typing direction multiple times.',
      anotherWord: 'Add more words that are less common.',
      useWords: 'Use multiple words, but avoid common phrases.',
      noNeed: 'You can create strong passwords without using symbols, numbers, or uppercase letters.',
      pwned: 'If you use this password elsewhere, you should change it.',
    },
  },

  save: {
    title: 'Save',
    packaging: 'How to package the files',
    archive: 'One archive',
    perFile: 'One per file',
    archiveName: 'Archive name',
    archiveHint: 'The folder structure, names and sizes inside stay hidden. Only the total size shows.',
    hideNames: 'Hide file names',
    hideNamesHint: 'Each file gets a random name; the real name is stored encrypted inside it.',
    where: 'Where',
    decryptHint: 'Every chunk is authenticated before it is saved. If a file fails, nothing from it is kept and Filehusk says which chunk failed.',
    streamTier: 'This browser can’t save into a folder, so results arrive as downloads. Chrome or Edge can save straight to a folder.',
    memoryTier: 'This browser holds each result in memory until it downloads, so keep jobs under 1 GB. Chrome or Edge can stream any size.',
  },

  /** Names of the files and folders Filehusk creates. */
  names: {
    archive: 'archive',
    encryptedFiles: 'Encrypted files',
    decryptedFiles: 'Decrypted files',
    encryptedSuffix: ' (encrypted)',
    decryptedSuffix: ' (decrypted)',
    fileType: 'Filehusk file',
  },

  advanced: {
    cipher: 'Cipher',
    aesNote: 'Default. Hardware-accelerated on almost every device.',
    xchachaNote: 'Fast in software, with long random nonces.',
    kdf: 'Key derivation',
    kdfOff: 'Only used with a passphrase.',
    argon2Note: 'Recommended. Memory-hard, so guessing on GPUs is expensive.',
    scryptNote: 'Memory-hard. A good choice where Argon2id isn’t accepted.',
    pbkdf2Note: 'For compatibility or FIPS environments only. Much cheaper to attack with GPUs.',
    memory: 'Memory',
    passes: 'Passes',
    lanes: 'Lanes',
    cost: 'Cost (log₂ N)',
    blockSize: 'Block size r',
    parallelism: 'Parallelism p',
    iterations: 'Iterations',
    usesMemory: (size: string) => `Uses ${size} of memory.`,
    measuring: 'Measuring…',
    calibrate: 'Calibrate to 1 second',
    calibrated: (seconds: string) => `About ${seconds} s on this device.`,
    calibrationFailed: 'Calibration failed.',
    reset: 'Reset',
    data: 'Data',
    chunkSize: 'Chunk size',
    default: 'default',
    compress: 'Compress before encrypting',
    compressHint: 'Off by default: the size of compressed output can reveal something about the content.',
    times: 'Keep modification times',
    timesArchive: 'Stored inside the archive.',
    timesPerFile: 'Only possible with one archive.',
  },

  kdf: {
    argon2id: (memory: string, passes: number) => `Argon2id (${memory}, ${count(passes, 'pass', 'passes')})`,
    scrypt: (logN: number, memory: string) => `scrypt (N = 2^${logN}, ${memory})`,
    pbkdf2: (iterations: number) => `PBKDF2-SHA-256 (${nf.format(iterations)} iterations)`,
    none: 'no key derivation',
  },

  plan: {
    addToEncrypt: 'Add files or a folder to encrypt.',
    addToDecrypt: 'Add .filehusk files to decrypt.',
    enterNewPassphrase: 'Enter a passphrase.',
    confirmPassphrase: 'Type the passphrase again to confirm it.',
    passphraseMismatch: "The two passphrases don't match.",
    chooseNewKeyFile: 'Choose a key file.',
    newKeyFileEmpty: 'The key file is empty. Choose a file with something in it.',
    archiveNameSlash: 'The archive name can’t contain / or \\.',
    badKdf: 'These key derivation settings are not allowed.',
    enterPassphrase: 'Enter the passphrase.',
    chooseKeyFile: 'Choose the key file.',
    keyFileEmpty: 'The key file is empty, so it can’t be the right one.',
    enterRawKey: 'Enter the key that was shown when these files were encrypted.',
    incompleteRawKey: 'That isn’t a complete key. It should be 43 characters (or 64 hex digits).',
    unreadableOne: (path: string) => `${path} can’t be decrypted. Remove it to continue.`,
    unreadableMany: (n: number) => `${nf.format(n)} files can’t be decrypted. Remove them to continue.`,

    encryptArchive: (w: What, output: string, cipher: string, compressed: boolean) =>
      `Encrypts ${what(w)} into one archive, ${output}, ${withCipher(cipher, compressed)}.`,
    encryptOne: (w: What, output: string, cipher: string, compressed: boolean) => `Encrypts ${what(w)} into ${output}, ${withCipher(cipher, compressed)}.`,
    encryptEach: (w: What, hideNames: boolean, cipher: string, compressed: boolean) =>
      `Encrypts ${what(w)} one by one, ${hideNames ? 'hiding their names' : 'keeping their names'}, ${withCipher(cipher, compressed)}.`,
    fromPassphrase: (kdf: string) => `The key comes from your passphrase through ${kdf}.`,
    fromKeyFile: (name: string | null) => `The key comes from ${keyFile(name)}.`,
    fromBoth: (kdf: string, name: string | null) => `The key needs both your passphrase (through ${kdf}) and ${keyFile(name)}.`,
    fromRandom: 'A new random key is made and shown to you once before it starts.',
    decrypt: (w: What, using: readonly Credential[]) => {
      const names = using.map((c) => ({ passphrase: 'your passphrase', keyFile: 'the key file', rawKey: 'the generated key' })[c]);
      return `Decrypts ${what(w)}${names.length ? ` using ${names.join(' and ')}` : ''}.`;
    },

    chooseWhere: 'You choose where to save it.',
    chooseFolder: 'You choose a folder to save it in.',
    filesIntoFolder: (folder: string) => `You choose a folder, and the files go into a new folder “${folder}” inside it.`,
    resultsIntoFolder: (folder: string) => `You choose a folder, and the results go into a new folder “${folder}” inside it.`,
    downloads: (outputs: number, streamed: boolean) => {
      const which = outputs > 1 ? `Each of the ${nf.format(outputs)} files downloads separately` : 'It downloads';
      return `${which} ${streamed ? 'to your Downloads folder' : 'when everything is finished'}.`;
    },
    resultsDownload: (streamed: boolean, archives: number) => {
      const tar = archives ? `; ${archives === 1 ? 'the archive arrives' : 'archives arrive'} as a .tar file, because this browser can’t save folders` : '';
      return `Results download ${streamed ? 'to your Downloads folder' : 'when everything is finished'}${tar}.`;
    },

    leaksSizes: 'Anyone who can see the encrypted files can still see how many there are and roughly how big each one is.',
    leaksNames: 'Anyone who can see the encrypted files can still see their names, the folder structure and roughly how big each one is.',
    losesFolders: 'This browser can’t save folders, so the folder structure is lost. Choose “One archive” to keep it.',
    losesEmptyFolders: (n: number) => `${count(n, 'empty folder')} can’t be kept when names are hidden.`,
    tooBig: (size: string) =>
      `This is ${size}, and this browser has to hold the result in memory before it can download, so it may fail. Chrome or Edge can stream any size.`,
  },

  run: {
    toContinue: (problem: string) => `To continue: ${problem}`,
    shortcut: 'Ctrl+Enter or ⌘+Enter',
    progress: 'Progress',
    starting: 'Starting…',
    cancelling: 'Cancelling…',
    derivingKey: 'Deriving the key from your passphrase…',
    working: { encrypt: 'Encrypting…', decrypt: 'Decrypting…', verify: 'Verifying…' },
    workingOn: (kind: Kind, name: string) => `${{ encrypt: 'Encrypting', decrypt: 'Decrypting', verify: 'Verifying' }[kind]} ${name}`,
    started: { encrypt: 'Encrypting started.', decrypt: 'Decrypting started.', verify: 'Verifying started.' },
    doneOf: (done: string, total: string) => `${done} of ${total}`,
    perSecond: (size: string) => `${size}/s`,
    timeLeft: (time: string) => `${time} left`,
  },

  results: {
    title: 'Recent activity',
    status: { done: 'Done', verified: 'Intact', failed: 'Failed', stopped: 'Stopped', note: 'Note' },
    verified: 'Every chunk authenticated. Nothing was saved.',
    jobs: { encrypt: 'Encryption', decrypt: 'Decryption', verify: 'Verification' },
    cancelled: (someKept: boolean) => `Cancelled. ${someKept ? 'Files finished before that were kept; ' : ''}nothing from the unfinished file was kept.`,
    emptyFolders: 'Empty folders',
    emptyFoldersLost: (n: number) => `${count(n, 'empty folder was', 'empty folders were')} not kept: hidden-name files can’t record them.`,
    newFolder: 'The new folder the results were saved in.',
    names: 'Names',
    renamed: (n: number) => `${count(n, 'file was', 'files were')} saved under a different name, because the name was taken or not allowed there.`,
    folders: 'Folders',
    flattened: 'This browser can’t save folders, so files were saved by name only.',
    stoppedAfter: (kind: Kind, n: number) => `Stopped after ${count(n, 'file')} ${DONE[kind]}`,
    someFailed: (kind: Kind, ok: number, all: number, failed: number) => `${nf.format(ok)} of ${count(all, 'file')} ${DONE[kind]}, ${nf.format(failed)} failed`,
    archived: (n: number, time: string | null) => `${count(n, 'file')} encrypted into one archive ${took(time)}`,
    finished: (kind: Kind, n: number, time: string | null) => `${count(n, 'file')} ${DONE[kind]} ${took(time)}`,
  },

  dialogs: {
    goBack: 'Go back',
    closeEsc: 'Close (Esc)',
    weakTitle: 'This passphrase is easy to guess',
    weakBody: (label: string, warning: string | null) =>
      `It is rated “${label}”. ${warning ? `${warning} ` : ''}Anyone who gets the encrypted files could try guesses offline, as fast as their hardware allows. A longer passphrase, or Generate, is much safer.`,
    weakConfirm: 'Encrypt anyway',
    largeTitle: 'This may be too large for this browser',
    largeBody: (size: string) =>
      `${size} has to be held in memory here before it downloads, and the tab may run out of memory. Chrome or Edge can stream any size straight to disk.`,
    largeConfirm: 'Try anyway',
    keyTitle: 'Save this key now',
    keyBody: 'This is the only key that can decrypt these files. Filehusk shows it once and does not keep it.',
    keyConfirm: 'Encrypt with this key',
    keySaved: 'I have saved this key somewhere safe. Without it, the files can’t be decrypted by anyone.',
    copy: 'Copy',
    copied: 'Copied. Clear your clipboard afterwards if others use this device.',
    copyBlocked: 'Copying was blocked. Select the key and copy it yourself.',
  },

  help: {
    title: 'Keyboard shortcuts',
    or: 'or',
    addFiles: 'Add files',
    run: 'Encrypt or decrypt',
    cancel: 'Cancel the running job, or close a dialog',
    show: 'Show this list',
    privacy:
      'Everything happens in this tab. Files, passphrases and keys never leave this device: the page is not allowed to make network requests.',
  },

  /** The English texts are in src/core/error-text.ts. */
  errors: ERROR_TEXT,
};

export type Messages = typeof en;
