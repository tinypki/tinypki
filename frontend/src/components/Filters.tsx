import {Input, Select} from "antd";
import {useSearchParams} from "react-router";

type Values<K extends string> = Record<K, string[]>;

/** What a list is filtered by. It's in the page's address, so that it can be linked to, and "back" works. */
export function useFilters<K extends string>(...names: K[]) {
    const [params, setParams] = useSearchParams();
    const search = params.get("search") ?? "";
    const values = Object.fromEntries(names.map((name) => [name, params.getAll(name)])) as Values<K>;

    /** The address with these changes, and without the page, which would be another one. */
    const changedParams = (changed: Partial<Values<K>> & { search?: string } = {}) => {
        const all = {...values, ...changed};
        const text = changed.search ?? search;
        return new URLSearchParams([
            ...(text ? [["search", text]] : []),
            ...names.flatMap((name) => all[name].map((value) => [name, value])),
        ]);
    };

    return {
        params, setParams, changedParams, search, values,
        filtered: !!search || names.some((name) => values[name].length > 0),
        change: (changed: Partial<Values<K>> & { search?: string }) => setParams(changedParams(changed)),
    };
}

interface FilterSelectProps {
    label: string;
    value: string[];
    options: { value: string; label: string }[] | undefined;
    onChange: (value: string[]) => void;
}

/** Any of the chosen values; `label` is what they are, such as "status". */
export const FilterSelect = ({label, value, options, onChange}: FilterSelectProps) => (
    <Select mode="multiple" allowClear placeholder={`Any ${label}`} aria-label={`Filter by ${label}`} style={{minWidth: 150}}
            value={value} options={options} onChange={onChange}/>
);

interface FilterSearchProps {
    value: string;
    /** What is searched */
    placeholder: string;
    label: string;
    onSearch: (value: string) => void;
}

export const FilterSearch = ({value, placeholder, label, onSearch}: FilterSearchProps) => (
    <Input.Search key={value} defaultValue={value} allowClear enterButton placeholder={placeholder} aria-label={label}
                  style={{width: 340, maxWidth: "100%"}} onSearch={(text) => onSearch(text.trim())}/>
);

/** Options that are called what they are. */
export const named = (names: string[] | undefined) => names?.map((name) => ({value: name, label: name}));
