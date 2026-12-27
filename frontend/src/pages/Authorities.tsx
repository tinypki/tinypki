import {Alert, App, Button, Card, Checkbox, Collapse, Descriptions, Flex, Form, Skeleton, Tag, Typography} from "antd";

import {useAuthorities, useCAExpiryWebhook, useMe, useSaveCAExpiryWebhook} from "../api/queries";
import type {Authority, ExpiryWebhook} from "../api/types";
import {CertificateDownloads, Contents, DESCRIPTIONS_PROPS, Mono} from "../components/CertificateContents";
import {ExpiryWebhookFields} from "../components/ExpiryWebhook";
import {Page, QueryError} from "../components/Page";
import {StatusTag} from "../components/Tags";
import {TimeText} from "../components/TimeText";
import {certificateStatus, certificateTitle, fileName} from "../lib/certificates";

const TYPES = {ROOT: "Root", INTERMEDIATE: "Intermediate"};

function AuthorityCard({cert}: { cert: Authority }) {
    const title = certificateTitle(cert);

    return (
        <Card title={<Flex gap={12} align="center" wrap style={{padding: "8px 0"}}>{title}<Tag>{TYPES[cert.type]}</Tag></Flex>}
              extra={<CertificateDownloads pem={cert.cert_pem} name={fileName(title)}/>}>
            <Flex vertical gap={24}>
                <Descriptions {...DESCRIPTIONS_PROPS} items={[
                    {key: "status", label: "Status", children: <StatusTag status={certificateStatus(cert)}/>},
                    {key: "subject", label: "Subject", children: <Mono>{cert.subject_name}</Mono>},
                    {key: "issuer", label: "Issuer", children: <Mono>{cert.issuer_name}</Mono>},
                    {key: "from", label: "Valid from", children: <TimeText value={cert.time_not_before} seconds/>},
                    {key: "until", label: "Valid until", children: <TimeText value={cert.time_not_after} seconds/>},
                    {key: "serial", label: "Serial number", children: <Mono copyable>{cert.serial_no}</Mono>},
                    {key: "fingerprint", label: "SHA-256 fingerprint", children: <Mono copyable>{cert.fingerprint_sha256}</Mono>},
                ]}/>
                <Collapse size="small" items={[
                    {
                        key: "contents", label: "Public key, extensions and signature",
                        children: cert.details
                            ? <Flex vertical gap={24}><Contents contents={cert.details}/></Flex>
                            : <Alert type="warning" showIcon title="TinyPKI can't read the rest of this certificate"/>,
                    },
                    {key: "pem", label: "PEM", children: <pre className="mono pem">{cert.cert_pem}</pre>},
                ]}/>
            </Flex>
        </Card>
    );
}

interface WebhookForm {
    on: boolean;
    webhook?: ExpiryWebhook;
}

/** Who is told before these certificates expire. */
function CAExpiryWebhook() {
    const {message} = App.useApp();
    const {data, error, isPending, refetch} = useCAExpiryWebhook(true);
    const save = useSaveCAExpiryWebhook();
    const [form] = Form.useForm<WebhookForm>();
    const on = Form.useWatch("on", form);

    if (isPending || error) {
        return <QueryError error={error} onRetry={() => void refetch()}/>;
    }

    const submit = async ({webhook}: WebhookForm) => {
        try {
            await save.mutateAsync(on && webhook ? {...webhook, url: webhook.url.trim()} : null);
            message.success("Saved");
        } catch {
            // shown below the form
        }
    };

    return (
        <Card title="Reminder">
            <Typography.Paragraph type="secondary">
                Nothing renews the CA's own certificates, and once one of them expires, no certificate works. Replacing them takes
                time to prepare, so have somebody told early.
            </Typography.Paragraph>
            <Form<WebhookForm> form={form} layout="vertical" onFinish={submit} style={{maxWidth: 560}}
                               initialValues={{on: !!data, webhook: data ?? {url: "", before: ["2y", "1y", "180d", "90d", "30d"]}}}>
                <Form.Item name="on" valuePropName="checked"><Checkbox>Call a webhook before they expire</Checkbox></Form.Item>
                {on && <ExpiryWebhookFields name="webhook"/>}
                <Flex vertical gap={16} align="flex-start">
                    {save.error && <Alert type="error" showIcon title={save.error.message}/>}
                    <Button type="primary" htmlType="submit" loading={save.isPending}>Save</Button>
                </Flex>
            </Form>
        </Card>
    );
}

export default function Authorities() {
    const {data: me} = useMe();
    const {data, error, isPending, refetch} = useAuthorities();

    return (
        <Page title="CA certificates"
              description="Step CA's own certificates. Whoever should trust certificates of this CA needs to have the root installed.">
            <QueryError error={error} onRetry={() => void refetch()}/>
            {isPending && <Skeleton active/>}
            {data?.map((cert) => <AuthorityCard key={`${cert.type}/${cert.fingerprint_sha256}`} cert={cert}/>)}
            {me?.role === "ADMIN" && <CAExpiryWebhook/>}
        </Page>
    );
}
