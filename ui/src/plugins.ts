import type {
  AppState,
  LoadedUiPlugin,
  PluginContext,
  PluginManifest,
  ToastItem,
} from './types.js';
import { escapeHtml } from './utils.js';

export type { LoadedUiPlugin, PluginContext } from './types.js';

export type PluginImporter = (url: string) => Promise<Record<string, unknown>>;

export type PluginLoader = (
  manifest: PluginManifest,
  importer?: PluginImporter,
) => Promise<LoadedUiPlugin | null>;

export interface PluginContextCallbacks {
  notify?: (level: ToastItem['level'], title: string, detail?: string) => void;
  refresh?: () => Promise<void>;
}

export function createPluginContext(
  manifest: PluginManifest,
  state: AppState,
  callbacks: PluginContextCallbacks = {},
): PluginContext {
  return {
    manifest,
    state,
    escapeHtml,
    notify: callbacks.notify ?? (() => {}),
    refresh: callbacks.refresh ?? (async () => {}),
  };
}

export function buildPluginEntryUrl(manifest: PluginManifest): string | null {
  if (!manifest.ui_entry) return null;
  const sep = manifest.ui_entry.includes('?') ? '&' : '?';
  return `${manifest.ui_entry}${sep}v=${encodeURIComponent(manifest.version)}`;
}

export async function loadPluginModule(
  manifest: PluginManifest,
  importer?: PluginImporter,
): Promise<LoadedUiPlugin | null> {
  const entryUrl = buildPluginEntryUrl(manifest);
  if (!entryUrl) return null;

  try {
    const mod = importer
      ? await importer(entryUrl)
      : ((await import(entryUrl)) as Record<string, unknown>);

    if (!mod || typeof mod.render !== 'function') {
      console.warn(
        `[gardenwall/plugins] Plugin "${manifest.id}" (${entryUrl}) does not export a render(ctx) function.`,
      );
      return null;
    }

    const render = mod.render as LoadedUiPlugin['render'];
    const onAction =
      typeof mod.onAction === 'function' ? (mod.onAction as LoadedUiPlugin['onAction']) : undefined;

    return {
      manifest,
      render,
      onAction,
    };
  } catch (err) {
    console.warn(`[gardenwall/plugins] Failed to load plugin "${manifest.id}" from ${entryUrl}:`, err);
    return null;
  }
}

export async function syncPluginModules(
  manifests: PluginManifest[],
  currentLoaded: Record<string, LoadedUiPlugin>,
  loader: PluginLoader = loadPluginModule,
  importer?: PluginImporter,
): Promise<Record<string, LoadedUiPlugin>> {
  const nextLoaded: Record<string, LoadedUiPlugin> = {};
  const loadTasks: Array<Promise<void>> = [];

  for (const manifest of manifests) {
    if (!manifest.ui_entry) continue;

    const existing = currentLoaded[manifest.id];
    if (
      existing &&
      existing.manifest.version === manifest.version &&
      existing.manifest.ui_entry === manifest.ui_entry
    ) {
      nextLoaded[manifest.id] = {
        ...existing,
        manifest,
      };
      continue;
    }

    loadTasks.push(
      loader(manifest, importer).then((loaded) => {
        if (loaded) {
          nextLoaded[manifest.id] = loaded;
        }
      }),
    );
  }

  await Promise.all(loadTasks);
  return nextLoaded;
}
