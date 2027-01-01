import {Alert, App, Flex, Form, Select, Skeleton, Typography} from "antd";
import {useState} from "react";
import {Link} from "react-router";

import {useEndAccess, usePerson} from "../api/queries";
import type {Person} from "../api/types";
import {ConfirmModal} from "./ConfirmModal";
import {QueryError} from "./Page";
import {ROLES} from "./Tags";
import {TimeText} from "./TimeText";

/** What ending somebody's access affects; everything that they have, or a part of it. */
export const AccessList = ({certificates, accounts, invitations}: Pick<Person, "certificates" | "accounts" | "invitations">) => (
    <Flex vertical gap={12} style={{marginBottom: 16}}>
        {certificates.length > 0 && (
            <div>
                <Typography.Text strong>Certificates to be revoked</Typography.Text>
                {certificates.map((o) => (
                    <div key={o.serial_no}>
                        <Link className="mono" to={`/certificates/${o.serial_no}`} title={o.serial_no}>{o.serial_no.slice(0, 12)}…</Link>
                        {" "}{o.blueprint ?? o.provisioner_name ?? ""}{o.panel && ", for this panel"}, until <TimeText value={o.time_not_after}/>
                    </div>
                ))}
            </div>
        )}
        {accounts.length > 0 && (
            <div>
                <Typography.Text strong>Accounts to be blocked</Typography.Text>
                {accounts.map((o) => <div key={o.id}>{o.name} ({o.provider_name}){o.blocked && ", blocked already"}</div>)}
            </div>
        )}
        {invitations.length > 0 && (
            <div>
                <Typography.Text strong>Invitations to be deleted</Typography.Text>
                {invitations.map((o) => <div key={o.id}>#{o.id} ({o.blueprint_name}), until <TimeText value={o.expires_at}/></div>)}
            </div>
        )}
    </Flex>
);

/** For somebody who leaves: everything that they have access with, and ending it. */
export function EndAccessModal({names, onClose}: {
    /** The alternative names that they have in certificates; only one is used, and can be chosen. */
    names: string[];
    onClose: () => void;
}) {
    const {message} = App.useApp();
    const [name, setName] = useState(names[0]);
    const {data: person, error, refetch} = usePerson(name);
    const endAccess = useEndAccess();
    const nothing = person && !person.panel_role && !person.certificates.length && !person.invitations.length
        && person.accounts.every((o) => o.blocked);

    return (
        <ConfirmModal
            // what was typed is for another name
            key={name}
            open
            title={`End all access of ${name}?`}
            okText="End access"
            expected={name}
            ready={!!person && !nothing}
            onClose={onClose}
            onConfirm={async () => {
                await endAccess.mutateAsync(name);
                message.success("Access ended");
            }}
        >
            <Typography.Paragraph>
                For somebody who leaves. This is everything with this name, and what accounts that have it obtained. Revoking
                certificates can&apos;t be undone.
            </Typography.Paragraph>
            {names.length > 1 && (
                <Form.Item label="Name" htmlFor="person-name">
                    <Select id="person-name" value={name} onChange={setName} options={names.map((value) => ({value, label: value}))}/>
                </Form.Item>
            )}
            <QueryError error={error} onRetry={() => void refetch()}/>
            {!person && !error && <Skeleton active/>}
            {person?.panel_role && (
                <Alert type="warning" showIcon style={{marginBottom: 16}}
                       title={`They are an ${ROLES[person.panel_role].label.toLowerCase()} of this panel, and will be removed from it`}/>
            )}
            {nothing && <Alert type="info" showIcon style={{marginBottom: 16}} title="They have no access"/>}
            {person && <AccessList {...person}/>}
        </ConfirmModal>
    );
}
