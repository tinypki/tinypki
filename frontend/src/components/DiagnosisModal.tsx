import {Alert, Button, Flex, Modal, Typography} from "antd";

import {useDiagnoseService} from "../api/queries";
import type {DiagnosisCheck} from "../api/types";

const TYPES: Record<DiagnosisCheck["result"], "success" | "error" | "warning"> = {OK: "success", FAILED: "error", UNKNOWN: "warning"};

/** Nothing is tried before the button is pressed. */
export function DiagnosisModal({service, onClose}: { service: string; onClose: () => void }) {
    const diagnose = useDiagnoseService();

    return (
        <Modal open title={`Check ${service}`} onCancel={onClose} footer={[
            <Button key="close" onClick={onClose}>Close</Button>,
            <Button key="run" type="primary" loading={diagnose.isPending} onClick={() => diagnose.mutate(service)}>
                {diagnose.data || diagnose.error ? "Check again" : "Check now"}
            </Button>,
        ]}>
            <Typography.Paragraph>
                TinyPKI looks up the public hostname, connects to it, and sends one request to the internal address. It does so from its
                own container, and not from the reverse proxy&apos;s, which may have other networks. This can take half a minute.
            </Typography.Paragraph>
            <Flex vertical gap={8}>
                {diagnose.error && <Alert type="error" showIcon title={diagnose.error.message}/>}
                {!diagnose.isPending && diagnose.data?.map(({name, result, message}) => (
                    <Alert key={name} type={TYPES[result]} showIcon title={name} description={message}/>
                ))}
            </Flex>
        </Modal>
    );
}
