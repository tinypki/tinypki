import {App, Button, Flex, Form, Input, Modal, Select, Typography} from "antd";
import {useState} from "react";

import {useTestWebhook, useWebhookSecret} from "../api/queries";
import {formatDuration, parseDuration} from "../lib/duration";

const SUGGESTED = ["180d", "90d", "30d", "14d", "7d", "1d"];

const SECRET_HELP = "Your server verifies with it that requests come from TinyPKI: the X-TinyPKI-Signature header is \"sha256=\" and the "
    + "hexadecimal HMAC-SHA256 of the request's body, with this text as the key. The secret belongs to the address, and changes only with it.";

/** Fields of api/types.ts's ExpiryWebhook in a form, under the given name. */
export function ExpiryWebhookFields({name}: { name: string }) {
    const {message} = App.useApp();
    const form = Form.useFormInstance();
    const url: string = Form.useWatch([name, "url"], form)?.trim() ?? "";
    const test = useTestWebhook();
    const getSecret = useWebhookSecret();
    const [secret, setSecret] = useState<string | null>(null);

    const run = async (action: () => Promise<unknown>) => {
        try {
            await action();
        } catch (e) {
            message.error((e as Error).message);
        }
    };

    const sendTest = () => run(async () => {
        const {delivered, error} = await test.mutateAsync(url);

        if (delivered) {
            message.success("The server accepted the test");
        } else {
            message.error(`The test wasn't delivered: ${error}`);
        }
    });

    return (
        <>
            <Form.Item name={[name, "url"]} label="Webhook"
                       rules={[{required: true, whitespace: true, message: "Enter an address"},
                           {pattern: /^\s*https?:\/\//i, message: "Has to start with https:// or http://."}]}
                       extra="Gets a POST request with JSON: a text for people, and the certificates for programs.">
                <Input autoComplete="off" placeholder="https://"/>
            </Form.Item>
            <Form.Item name={[name, "before"]} label="How long before the end"
                       rules={[{required: true, message: "Enter a duration"}, {
                           validator: async (_, values: string[] = []) => {
                               const wrong = values.find((v) => !parseDuration(v));

                               if (wrong) {
                                   throw new Error(`${wrong} isn't a duration. Enter e.g. 30d or 12h.`);
                               }
                           },
                       }]}
                       extra="Each certificate is reported once for each of them.">
                <Select mode="tags" maxCount={5} options={SUGGESTED.map((value) => ({value, label: formatDuration(value)}))}
                        placeholder="e.g. 30d"/>
            </Form.Item>
            <Flex gap={8} wrap style={{marginBottom: 24}}>
                <Button size="small" disabled={!url} loading={test.isPending} onClick={() => void sendTest()}>Send a test</Button>
                <Button size="small" disabled={!url} loading={getSecret.isPending}
                        onClick={() => void run(async () => setSecret((await getSecret.mutateAsync(url)).secret))}>
                    Show signing secret
                </Button>
            </Flex>
            <Modal open={secret !== null} title="Webhook signing secret" onCancel={() => setSecret(null)}
                   footer={<Button type="primary" onClick={() => setSecret(null)}>Done</Button>}>
                <Typography.Paragraph>{SECRET_HELP}</Typography.Paragraph>
                <Typography.Paragraph code copyable className="mono" style={{wordBreak: "break-all"}}>{secret}</Typography.Paragraph>
            </Modal>
        </>
    );
}
