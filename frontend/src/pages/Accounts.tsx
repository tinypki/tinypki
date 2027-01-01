import {StopOutlined, UnlockOutlined, UserDeleteOutlined} from "@ant-design/icons";
import {App, Button, Card, Flex, Table, type TableColumnsType, Tag, Tooltip, Typography} from "antd";
import {useState} from "react";
import {Link} from "react-router";

import {ACCOUNTS_PER_PAGE, useAccounts, useBlueprints, useSetAccountBlocked} from "../api/queries";
import type {Account} from "../api/types";
import {ConfirmModal} from "../components/ConfirmModal";
import {FilterSearch, FilterSelect, named, useFilters} from "../components/Filters";
import {Page, QueryError} from "../components/Page";
import {EndAccessModal} from "../components/PersonAccess";
import {Empty} from "../components/Tags";
import {TimeText} from "../components/TimeText";

/** As in the webapp's internal/enrollment.py. */
const WRONG_CODES_LIMIT = 5;

const STATUSES = [
    {value: "WITH_CERTIFICATES", label: "Has valid certificates"},
    {value: "WITHOUT_CERTIFICATES", label: "No valid certificates"},
    {value: "BLOCKED", label: "Blocked"},
];

const accountName = (o: Account) => o.username ?? o.email ?? o.subject;

export default function Accounts() {
    const {message} = App.useApp();
    const {params, setParams, changedParams, change, filtered, search, values: {status, provider, blueprint}} =
        useFilters("status", "provider", "blueprint");
    const page = Math.max(1, Number.parseInt(params.get("page") ?? "", 10) || 1);
    const {data: blueprints} = useBlueprints();
    const {data, error, isPending, isPlaceholderData, refetch} = useAccounts({search, page, status, provider, blueprint});
    const setBlocked = useSetAccountBlocked();
    const [blocking, setBlocking] = useState<Account | null>(null);
    const [ending, setEnding] = useState<string | null>(null);

    const goTo = (nextPage: number) => {
        const next = changedParams();

        if (nextPage > 1) {
            next.set("page", String(nextPage));
        }

        setParams(next);
    };

    const unblock = async (account: Account) => {
        try {
            await setBlocked.mutateAsync({id: account.id, blocked: false});
            message.success("Account unblocked");
        } catch (e) {
            message.error((e as Error).message);
        }
    };

    const columns: TableColumnsType<Account> = [
        {
            title: "Account", key: "account",
            render: (_, o) => (
                <Flex vertical>
                    <Flex gap={8} align="center">
                        {accountName(o)}{o.blocked && <Tag color="error" style={{margin: 0}}>
                            {o.wrong_codes >= WRONG_CODES_LIMIT ? "Blocked: too many wrong codes" : "Blocked"}
                        </Tag>}
                    </Flex>
                    {o.name && <Typography.Text type="secondary">{o.name}</Typography.Text>}
                </Flex>
            ),
        },
        {title: "E-mail", dataIndex: "email", render: (value: string | null) => value ?? <Empty/>},
        {title: "Provider", dataIndex: "provider_name"},
        {title: "Last signed in", dataIndex: "last_sign_in_at", render: (value: string) => <TimeText value={value}/>},
        {
            title: "Valid certificates", dataIndex: "valid_certificates",
            render: (serials: string[]) => serials.length
                ? <Flex gap={12} wrap>{serials.map((serial) => (
                    <Link key={serial} className="mono" to={`/certificates/${serial}`} title={serial}>
                        {serial.slice(0, 12)}…
                    </Link>
                ))}</Flex>
                : <Empty/>,
        },
        {
            key: "actions", width: 130, fixed: "right",
            // an account that was blocked because of wrong codes still has its certificates
            render: (_, o) => <Flex justify="end">
                {o.blocked && <Tooltip title="Unblock">
                    <Button type="text" icon={<UnlockOutlined/>} aria-label={`Unblock ${accountName(o)}`}
                            onClick={() => void unblock(o)}/>
                </Tooltip>}
                {(!o.blocked || o.valid_certificates.length > 0) && <Tooltip title="Block and revoke certificates">
                    <Button type="text" danger icon={<StopOutlined/>} aria-label={`Block ${accountName(o)}`}
                            onClick={() => setBlocking(o)}/>
                </Tooltip>}
                {o.email && <Tooltip title="End this person's access: also other accounts, certificates and invitations">
                    <Button type="text" danger icon={<UserDeleteOutlined/>} aria-label={`End the access of ${accountName(o)}`}
                            onClick={() => setEnding(o.email)}/>
                </Tooltip>}
            </Flex>,
        },
    ];

    return (
        <Page
            title="Accounts"
            description="Collaborators who got a certificate, or entered a one-time code, after signing in with an identity provider. Deleting their account there doesn't affect certificates they already have: block them here."
            actions={<>
                <FilterSelect label="status" value={status} options={STATUSES} onChange={(value) => change({status: value})}/>
                <FilterSelect label="provider" value={provider} options={named(data?.providers)}
                              onChange={(value) => change({provider: value})}/>
                <FilterSelect label="blueprint" value={blueprint} options={named(blueprints?.map((o) => o.name))}
                              onChange={(value) => change({blueprint: value})}/>
                <FilterSearch value={search} placeholder="Name, e-mail, provider's ID or serial number" label="Search accounts"
                              onSearch={(value) => change({search: value})}/>
            </>}
        >
            <QueryError error={error} onRetry={() => void refetch()}/>
            <Card styles={{body: {padding: 0}}}>
                <Table size="middle" rowKey="id" columns={columns} dataSource={data?.accounts} loading={isPending || isPlaceholderData}
                       scroll={{x: 900}} locale={{emptyText: filtered ? "No accounts match." : "No accounts."}}
                       pagination={{current: page, total: data?.count, pageSize: ACCOUNTS_PER_PAGE, onChange: goTo,
                           showSizeChanger: false, hideOnSinglePage: true, style: {padding: "0 16px"}}}/>
            </Card>
            {ending && <EndAccessModal names={[ending]} onClose={() => setEnding(null)}/>}
            {blocking && (
                <ConfirmModal
                    open
                    title={`Block ${accountName(blocking)}?`}
                    okText="Block"
                    expected={accountName(blocking)}
                    onClose={() => setBlocking(null)}
                    onConfirm={async () => {
                        await setBlocked.mutateAsync({id: blocking.id, blocked: true});
                        message.success("Account blocked");
                    }}
                >
                    <Typography.Paragraph>
                        {blocking.valid_certificates.length
                            ? `All of their valid certificates (${blocking.valid_certificates.length}) are revoked, which can't be undone, and they can't get new ones.`
                            : "They can't get new certificates any more."}
                    </Typography.Paragraph>
                </ConfirmModal>
            )}
        </Page>
    );
}
