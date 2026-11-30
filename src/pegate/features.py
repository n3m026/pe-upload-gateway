"""Canonical PE feature schema shared by training (M1) and the pefile extractor (M2).

Order matters: the trained pipeline consumes columns in exactly this order.
"""

FEATURE_COLUMNS: tuple[str, ...] = (
    "Machine", "SizeOfOptionalHeader", "Characteristics", "MajorLinkerVersion",
    "MinorLinkerVersion", "SizeOfCode", "SizeOfInitializedData",
    "SizeOfUninitializedData", "AddressOfEntryPoint", "BaseOfCode",
    "BaseOfData", "ImageBase", "SectionAlignment", "FileAlignment",
    "MajorOperatingSystemVersion", "MinorOperatingSystemVersion",
    "MajorImageVersion", "MinorImageVersion", "MajorSubsystemVersion",
    "MinorSubsystemVersion", "SizeOfImage", "SizeOfHeaders", "CheckSum",
    "Subsystem", "DllCharacteristics", "SizeOfStackReserve",
    "SizeOfStackCommit", "SizeOfHeapReserve", "SizeOfHeapCommit",
    "LoaderFlags", "NumberOfRvaAndSizes", "SectionsNb",
    "SectionsMeanEntropy", "SectionsMinEntropy", "SectionsMaxEntropy",
    "SectionsMeanRawsize", "SectionsMinRawsize", "SectionMaxRawsize",
    "SectionsMeanVirtualsize", "SectionsMinVirtualsize",
    "SectionMaxVirtualsize", "ImportsNbDLL", "ImportsNb",
    "ImportsNbOrdinal", "ExportNb", "ResourcesNb", "ResourcesMeanEntropy",
    "ResourcesMinEntropy", "ResourcesMaxEntropy", "ResourcesMeanSize",
    "ResourcesMinSize", "ResourcesMaxSize", "LoadConfigurationSize",
    "VersionInformationSize",
)

# Coarse structural signature used as a grouping key for validation. Samples that
# share these fields are almost always rebuilds/repacks of the same binary, so they
# must land on the same side of a train/test split. Proxy for missing family labels.
STRUCTURAL_GROUP_COLUMNS: tuple[str, ...] = (
    "Machine", "SizeOfCode", "SizeOfInitializedData", "SectionsNb",
    "ImportsNbDLL", "ImportsNb", "ExportNb", "ResourcesNb",
)

TARGET = "is_malware"  # 1 = malware (positive class), 0 = benign
