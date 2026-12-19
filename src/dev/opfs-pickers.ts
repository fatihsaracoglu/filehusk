/**
 * Development only (loaded from main.tsx when the URL has ?opfs, and stripped
 * from production builds): stand-in pickers backed by the origin-private file
 * system, so the whole UI can be driven by automation without native dialogs
 * or real downloads.
 *
 * - Folder picker, read mode: the first folder inside `filehusk-ui-input/`.
 * - Folder picker, readwrite mode, and save picker: `filehusk-ui-test/`.
 */
export const OPFS_TEST_DIR = 'filehusk-ui-test';
export const OPFS_INPUT_DIR = 'filehusk-ui-input';

export async function installOpfsPickers(): Promise<void> {
  const root = await navigator.storage.getDirectory();
  // Looked up on every call: tests may delete and recreate these folders.
  const out = () => root.getDirectoryHandle(OPFS_TEST_DIR, { create: true });
  const w = window as unknown as Record<string, unknown>;
  w.showDirectoryPicker = async (o?: { mode?: string }) => {
    if (o?.mode === 'readwrite') return out();
    const input = await root.getDirectoryHandle(OPFS_INPUT_DIR, { create: true });
    for await (const h of input.values()) if (h.kind === 'directory') return h;
    throw new DOMException('Nothing to pick', 'AbortError');
  };
  w.showSaveFilePicker = async (o?: { suggestedName?: string }) => (await out()).getFileHandle(o?.suggestedName ?? 'output.filehusk', { create: true });
}
