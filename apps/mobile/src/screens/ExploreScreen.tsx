
import { ScrollView, StyleSheet, Text, View } from 'react-native';

import {
  AnimatedGlassSurface,
} from '../components/glass';

import ScreenContainer from './ScreenContainer';
import ScreenHeader from '../components/ScreenHeader';
import { darkTheme, spacing } from '../design-system';

const categories = [
  { title: 'Inspire', description: 'Discover ideas, stories and perspectives.', symbol: '✦' },
  { title: 'Connect', description: 'Find people and communities.', symbol: '◎' },
  { title: 'Create', description: 'Turn your imagination into something real.', symbol: '+' },
  { title: 'Learn', description: 'Explore knowledge and new skills.', symbol: '◇' },
  { title: 'Earn', description: 'Find meaningful opportunities.', symbol: '↗' },
  { title: 'Experiences', description: 'Discover events, missions and activities.', symbol: '⌘' },
];

export default function ExploreScreen() {
  return (
    <ScreenContainer>
      <ScrollView
        showsVerticalScrollIndicator={false}
        contentContainerStyle={styles.content}
      >
        <ScreenHeader
          title="Explore"
          subtitle="Find what is possible."
        />

        <Text style={styles.headline}>A world of possibilities.</Text>
        <Text style={styles.description}>
          Explore ideas, people, communities and opportunities beyond
          the ordinary.
        </Text>

        <View style={styles.grid}>
          {categories.map((category) => (
            <AnimatedGlassSurface
              key={category.title}
              theme={darkTheme}
              style={styles.card}
            >
              <View style={styles.symbolContainer}>
                <Text style={styles.symbol}>{category.symbol}</Text>
              </View>
              <Text style={styles.title}>{category.title}</Text>
              <Text style={styles.cardDescription}>
                {category.description}
              </Text>
            </AnimatedGlassSurface>
          ))}
        </View>
      </ScrollView>
    </ScreenContainer>
  );
}

const styles = StyleSheet.create({
  content: {
    padding: spacing.base,
    paddingTop: 16,
    paddingBottom: 36,
  },
  headline: {
    color: '#F7F8FF',
    fontSize: 28,
    fontWeight: '800',
    marginTop: 24,
  },
  description: {
    color: '#A6ADC7',
    fontSize: 14,
    lineHeight: 22,
    marginTop: 10,
    marginBottom: 24,
  },
  grid: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    gap: 12,
  },
  card: {
    width: '48%',
    minHeight: 150,
    padding: 15,
  },
  symbolContainer: {
    width: 38,
    height: 38,
    borderRadius: 13,
    backgroundColor: 'rgba(169,149,255,0.17)',
    alignItems: 'center',
    justifyContent: 'center',
    marginBottom: 13,
  },
  symbol: {
    color: '#C8BBFF',
    fontSize: 22,
    fontWeight: '700',
  },
  title: {
    color: '#F7F8FF',
    fontSize: 16,
    fontWeight: '700',
  },
  cardDescription: {
    color: '#929AB8',
    fontSize: 11,
    lineHeight: 17,
    marginTop: 6,
  },
});
