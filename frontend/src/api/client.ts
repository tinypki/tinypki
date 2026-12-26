/** An error response of the TinyPKI API (or a failure to reach it, with status 0). */
export class ApiError extends Error {
    constructor(readonly status: number, readonly code: string | null, message: string) {
        super(message);
        this.name = "ApiError";
    }
}

/** The API reports all errors as {error: {code, message}}; others are e.g. a reverse proxy's. */
export function parseError(status: number, body: unknown): ApiError {
    const error = (body as { error?: { code: string; message: string } } | null)?.error;

    if (error?.message) {
        return new ApiError(status, error.code, error.message);
    }

    return new ApiError(status, null, `The server responded with HTTP ${status}.`);
}

export async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
    let response: Response;

    try {
        response = await fetch(path, {
            method,
            headers: body === undefined ? undefined : {"Content-Type": "application/json"},
            body: body === undefined ? undefined : JSON.stringify(body),
        });
    } catch {
        throw new ApiError(0, null, "Unable to reach the server.");
    }

    if (response.status === 204) {
        return undefined as T;
    }

    const isJson = response.headers.get("Content-Type")?.includes("application/json");
    const content: unknown = isJson ? await response.json() : null;

    if (!response.ok || !isJson) {
        throw parseError(response.status, content);
    }

    return content as T;
}
