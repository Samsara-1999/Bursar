export function isPasskeySupported(): boolean {
  return (
    typeof window !== "undefined" &&
    typeof window.PublicKeyCredential !== "undefined" &&
    typeof navigator !== "undefined" &&
    !!navigator.credentials &&
    typeof navigator.credentials.create === "function" &&
    typeof navigator.credentials.get === "function"
  );
}

export function isWebAuthnSecureContext(): boolean {
  if (typeof window === "undefined") return false;
  const host = window.location.hostname;
  if (host === "localhost") return true;
  if (window.location.protocol !== "https:") return false;
  // WebAuthn 不允许 IP 地址作为 RP ID
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":")) return false;
  return !!window.isSecureContext;
}

export async function isConditionalPasskeyAvailable(): Promise<boolean> {
  if (!isPasskeySupported() || !isWebAuthnSecureContext()) return false;
  try {
    const fn = (window.PublicKeyCredential as any)?.isConditionalMediationAvailable;
    if (typeof fn !== "function") return false;
    return Boolean(await fn.call(window.PublicKeyCredential));
  } catch {
    return false;
  }
}

export function base64UrlToBuffer(value: string): ArrayBuffer {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const pad = normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
  const binary = atob(normalized + pad);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

export function bufferToBase64Url(buffer: ArrayBuffer | ArrayBufferView): string {
  const bytes =
    buffer instanceof ArrayBuffer
      ? new Uint8Array(buffer)
      : new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export async function createPasskeyCredential(publicKeyJson: Record<string, any>): Promise<Record<string, any>> {
  const pk: PublicKeyCredentialCreationOptions = {
    ...publicKeyJson,
    challenge: base64UrlToBuffer(String(publicKeyJson.challenge || "")),
    user: {
      ...publicKeyJson.user,
      id: base64UrlToBuffer(String(publicKeyJson.user?.id || "")),
    },
    excludeCredentials: Array.isArray(publicKeyJson.excludeCredentials)
      ? publicKeyJson.excludeCredentials.map((item: any) => ({
          ...item,
          id: base64UrlToBuffer(String(item.id || "")),
        }))
      : undefined,
  } as PublicKeyCredentialCreationOptions;

  const cred = (await navigator.credentials.create({ publicKey: pk })) as PublicKeyCredential | null;
  if (!cred) {
    throw new Error("未获取到通行密钥凭证");
  }
  const response = cred.response as AuthenticatorAttestationResponse;
  const transports = typeof response.getTransports === "function" ? response.getTransports() : undefined;
  return {
    id: cred.id,
    rawId: bufferToBase64Url(cred.rawId),
    type: cred.type,
    authenticatorAttachment: (cred as any).authenticatorAttachment ?? undefined,
    clientExtensionResults: typeof cred.getClientExtensionResults === "function" ? cred.getClientExtensionResults() : {},
    response: {
      attestationObject: bufferToBase64Url(response.attestationObject),
      clientDataJSON: bufferToBase64Url(response.clientDataJSON),
      ...(transports && transports.length > 0 ? { transports } : {}),
    },
  };
}

export async function getPasskeyAssertion(
  publicKeyJson: Record<string, any>,
  opts?: { mediation?: CredentialMediationRequirement; signal?: AbortSignal },
): Promise<Record<string, any>> {
  const rawTimeout = Number(publicKeyJson.timeout || 0);
  const pk: PublicKeyCredentialRequestOptions = {
    challenge: base64UrlToBuffer(String(publicKeyJson.challenge || "")),
    timeout: Number.isFinite(rawTimeout) && rawTimeout >= 300000 ? rawTimeout : 300000,
    ...(publicKeyJson.rpId ? { rpId: String(publicKeyJson.rpId) } : {}),
    ...(publicKeyJson.userVerification ? { userVerification: publicKeyJson.userVerification } : {}),
  };
  if (Array.isArray(publicKeyJson.allowCredentials) && publicKeyJson.allowCredentials.length > 0) {
    pk.allowCredentials = publicKeyJson.allowCredentials.map((item: any) => ({
      type: item.type || "public-key",
      id: base64UrlToBuffer(String(item.id || "")),
    }));
  }

  const getOpts: CredentialRequestOptions = {
    publicKey: pk,
    ...(opts?.mediation ? { mediation: opts.mediation } : {}),
    ...(opts?.signal ? { signal: opts.signal } : {}),
  };
  const cred = (await navigator.credentials.get(getOpts)) as PublicKeyCredential | null;
  if (!cred) {
    throw new Error("未获取到通行密钥验证结果");
  }
  const response = cred.response as AuthenticatorAssertionResponse;
  return {
    id: cred.id,
    rawId: bufferToBase64Url(cred.rawId),
    type: cred.type,
    authenticatorAttachment: (cred as any).authenticatorAttachment ?? undefined,
    clientExtensionResults: typeof cred.getClientExtensionResults === "function" ? cred.getClientExtensionResults() : {},
    response: {
      authenticatorData: bufferToBase64Url(response.authenticatorData),
      clientDataJSON: bufferToBase64Url(response.clientDataJSON),
      signature: bufferToBase64Url(response.signature),
      userHandle: response.userHandle ? bufferToBase64Url(response.userHandle) : null,
    },
  };
}
