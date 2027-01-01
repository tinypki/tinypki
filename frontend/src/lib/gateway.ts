import type {AccessRule, Holders, Provisioner, Service, ServiceSettings} from "../api/types";

export type RuleField = keyof AccessRule;

export const RULE_FIELDS: Record<RuleField, { label: string; short: string; placeholder: string }> = {
    blueprints: {label: "Blueprint", short: "blueprint", placeholder: "Issued with…"},
    identities: {label: "E-mail or DNS name", short: "name", placeholder: "janusz@example.com, *@example.com"},
    identity_providers: {label: "Identity provider", short: "signed in with", placeholder: "Signed in with…"},
    organizational_units: {label: "Organizational unit (OU)", short: "OU", placeholder: "IT"},
    organizations: {label: "Organization (O)", short: "O", placeholder: "Example Ltd"},
    provisioners: {label: "Provisioner", short: "provisioner", placeholder: "Issued through…"},
};
export const FIELD_ORDER = Object.keys(RULE_FIELDS) as RuleField[];

const EMPTY_RULE: AccessRule = {
    identities: [], blueprints: [], identity_providers: [], provisioners: [], organizations: [], organizational_units: [],
};

/** In the form, a rule is a list of conditions. */
export interface RuleForm {
    conditions: { field: RuleField; values: string[] }[];
}

export const toRuleForm = (rule: AccessRule): RuleForm => ({
    conditions: FIELD_ORDER.filter((field) => rule[field].length).map((field) => ({field, values: rule[field]})),
});

export const fromRuleForm = ({conditions}: RuleForm): AccessRule =>
    conditions.reduce((rule, {field, values}) => ({...rule, [field]: values}), EMPTY_RULE);

/** E.g. "blueprint employees or guests, and OU IT". */
export const describeRule = (rule: AccessRule) => FIELD_ORDER.filter((field) => rule[field].length)
    .map((field) => `${RULE_FIELDS[field].short} ${rule[field].join(" or ")}`).join(", and ");

/** The one that bootstrap creates for collaborators: TINYPKI_COLLABORATORS_PROVISIONER in webapp/app/config.py. */
const COLLABORATORS_PROVISIONER = "collaborators";

/** What a new blueprint starts with. The default provisioner is TinyPKI's own, whose certificates are for servers too. */
export const suggestedProvisioner = (registered: Provisioner[]) =>
    (registered.find((o) => o.name === COLLABORATORS_PROVISIONER) ?? registered.find((o) => o.is_default) ?? registered[0])?.name;

/**
 * What a new service starts with: the provisioners allowed for signing in to the panel, which is what null means, and the one for
 * collaborators if there is one.
 */
export const suggestedAcceptedProvisioners = (registered: Provisioner[]) =>
    registered.some((o) => o.name === COLLABORATORS_PROVISIONER && !o.allows_sign_in)
        ? registered.filter((o) => o.allows_sign_in || o.name === COLLABORATORS_PROVISIONER).map((o) => o.name)
        : null;

// RFC 4918
const WEBDAV = ["Depth", "Destination", "If", "Lock-Token", "Overwrite", "Timeout"];

/**
 * What services need besides the headers that all of them get (CLIENT_HEADERS in webapp/app/internal/gateway_config.py), to choose
 * from in the form. The names are written as TinyPKI stores them. Those of applications are from their source code. Never add one with
 * which an application is told who the user is, such as X-Grafana-User: anybody who can use the service could send it.
 */
export const HEADER_SETS: { label: string; headers: string[] }[] = [
    {label: "WebDAV", headers: WEBDAV},
    // tus 1.0, and the draft of the IETF that follows it
    {
        label: "Resumable uploads", headers: [
            "Tus-Resumable", "Upload-Checksum", "Upload-Complete", "Upload-Concat", "Upload-Defer-Length",
            "Upload-Draft-Interop-Version", "Upload-Length", "Upload-Metadata", "Upload-Offset",
        ],
    },
    {
        label: "Grafana", headers: [
            "X-Cache-Skip", "X-Dashboard-Title", "X-Dashboard-Uid", "X-Datasource-Uid", "X-Grafana-Action", "X-Grafana-Device-Id",
            "X-Grafana-From-Expr", "X-Grafana-Nocache", "X-Grafana-Org-Id", "X-Panel-Id", "X-Panel-Plugin-Id", "X-Panel-Title",
            "X-Plugin-Id", "X-Query-Group-Id",
        ],
    },
    {
        label: "Nextcloud", headers: [
            ...WEBDAV, "Oc-Checksum", "Oc-Total-Length", "Ocs-Apirequest", "Requesttoken", "X-Hash", "X-Nc-Files", "X-Nc-Nickname",
            "X-Nc-Skip-Trashbin", "X-Nc-Webdav-Auto-Mkcol", "X-Oc-Ctime", "X-Oc-Mtime",
        ],
    },
    {label: "Proxmox VE", headers: ["Csrfpreventiontoken"]},
];

const lower = (names: string[]) => new Set(names.map((name) => name.toLowerCase()));

/** Adds the headers that aren't there yet. */
export const withHeaders = (names: string[], added: string[]) => {
    const present = lower(names);
    return [...names, ...added.filter((name) => !present.has(name.toLowerCase()))];
};

const optional = (value?: string | null) => value?.trim() || null;

/** The settings of a service as its form has them. */
export const toServiceSettings = (values: ServiceSettings): ServiceSettings => {
    const https = values.upstream.trim().toLowerCase().startsWith("https://");

    return {
        hostname: values.hostname.trim(),
        upstream: values.upstream.trim(),
        upstream_host: optional(values.upstream_host),
        // the field is hidden otherwise
        upstream_ca: https ? optional(values.upstream_ca) : null,
        enabled: values.enabled,
        send_identity: values.send_identity,
        foreign_requests: values.foreign_requests,
        extra_headers: values.extra_headers,
        collaborators: values.collaborators,
        groups: values.groups,
        provisioners: values.provisioners?.length ? values.provisioners : null,
    };
};

export const settingsOf = ({name: _name, url: _url, problem: _problem, ...settings}: Service): ServiceSettings => settings;

/** In one sentence, what a change that is being previewed means. */
export function describeHolders({count, gain, lose}: Pick<Holders, "count" | "gain" | "lose">): string {
    const changes = [...(gain ? [`${gain} added`] : []), ...(lose ? [`${lose} removed`] : [])];
    return `${count} valid certificate${count === 1 ? "" : "s"} (${changes.join(", ") || "no change"})`;
}
