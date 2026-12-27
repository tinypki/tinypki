import {AppstoreOutlined} from "@ant-design/icons";
import {Alert, Button, Flex, Result, Spin} from "antd";
import type {ReactNode} from "react";
import {Link} from "react-router";

import {ApiError} from "../src/api/client";
import {useMe} from "../src/api/queries";
import type {Me} from "../src/api/types";
import {hasDownloadedCertificate} from "../src/lib/redeem";
import {useTexts} from "./language";
import {PageFrame} from "./PageFrame";

function NotSignedIn({error, onRetry}: { error: Error; onRetry: () => void }) {
    const {t, translate} = useTexts();
    const refused = error instanceof ApiError && (error.status === 401 || error.status === 403);
    const noCertificate = error instanceof ApiError && error.code === "AUTH_NO_CLIENT_CERT";

    return (
        <Result
            status={noCertificate ? "info" : refused ? "warning" : "error"}
            title={noCertificate ? t.needCertificate : refused ? t.certificateRefused : t.unavailable}
            subTitle={noCertificate ? t.needCertificateHint : translate(error.message)}
            extra={[
                refused && <Link key="access" to="/access"><Button type="primary" size="large">{t.getCertificate}</Button></Link>,
                <Button key="retry" size="large" onClick={onRetry}>{t.tryAgain}</Button>,
            ]}
        >
            {noCertificate && hasDownloadedCertificate() && (
                <Alert type="info" showIcon title={t.justInstalled} description={t.justInstalledHint}/>
            )}
        </Result>
    );
}

function SignedIn({me}: { me: Me }) {
    const {t} = useTexts();

    return <Result
        status="success"
        title={t.certificateWorks}
        subTitle={t.signedInAs(me.identity, me.services.length)}
        extra={(me.landing_url || me.panel_url) && [
            me.landing_url && (
                <Button key="landing" type={me.services.length ? "default" : "primary"} size="large" href={me.landing_url}>{t.continue}</Button>
            ),
            // reachable from the intranet only, as a rule
            me.panel_url && <Button key="panel" size="large" href={me.panel_url}>{t.openPanel}</Button>,
        ]}
    >
        {me.services.length > 0 && (
            <Flex component="ul" gap={12} wrap justify="center" style={{listStyle: "none", margin: 0, padding: 0}}>
                {me.services.map(({name, url}) => (
                    <li key={url}>
                        <Button size="large" icon={<AppstoreOutlined/>} href={url} style={{minWidth: 180}}>{name}</Button>
                    </li>
                ))}
            </Flex>
        )}
    </Result>;
}

export function MyServices() {
    const {t} = useTexts();
    const {data: me, error, refetch} = useMe();
    let content: ReactNode = <Spin fullscreen/>;

    if (me) {
        content = <SignedIn me={me}/>;
    } else if (error) {
        content = <NotSignedIn error={error} onRetry={() => void refetch()}/>;
    }

    return <PageFrame title={t.yourServices} width={760}>{content}</PageFrame>;
}
