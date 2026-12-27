import {DesktopOutlined, MoonOutlined, SunOutlined} from "@ant-design/icons";
import {Segmented} from "antd";

import {type ThemeMode, useThemeMode} from "../theme";

const ENGLISH = {label: "Color theme", system: "Follow the system", light: "Light", dark: "Dark"};

/** The portal passes its own translation. */
export function ThemeSwitch({labels = ENGLISH}: { labels?: typeof ENGLISH }) {
    const {mode, setMode} = useThemeMode();

    return (
        <Segmented<ThemeMode>
            size="small"
            style={{alignSelf: "flex-start"}}
            aria-label={labels.label}
            value={mode}
            onChange={setMode}
            options={[
                {value: "system", icon: <DesktopOutlined/>, title: labels.system},
                {value: "light", icon: <SunOutlined/>, title: labels.light},
                {value: "dark", icon: <MoonOutlined/>, title: labels.dark},
            ]}
        />
    );
}
