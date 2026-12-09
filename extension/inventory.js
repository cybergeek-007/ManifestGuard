export async function collectExtensions() {
  const installed = await chrome.management.getAll();
  return installed
    .filter(extension => extension.type === "extension" && extension.id !== chrome.runtime.id)
    .map(extension => ({
      id: extension.id,
      name: extension.name,
      version: extension.version,
      description: extension.description || "",
      permissions: extension.permissions || [],
      hostPermissions: extension.hostPermissions || [],
      enabled: extension.enabled,
      installType: extension.installType,
      homepageUrl: extension.homepageUrl || "",
    }));
}
